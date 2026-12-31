//! Visual SFTP backend: a self-contained SFTP version 3 client that drives
//! the system OpenSSH client over binary-clean pipes (`ssh -s -- host sftp`).
//!
//! Terminal sessions keep using a PTY; this channel deliberately does not,
//! because PTY newline translation corrupts the binary protocol stream.

use crate::{
    askpass::{self, Askpass},
    diagnostics,
    ssh::{self, Endpoint, SessionKind},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};
use tauri::{Emitter, Manager, ipc::Channel};
use uuid::Uuid;
use zeroize::Zeroizing;

// SFTP version 3 packet types.
const SSH_FXP_INIT: u8 = 1;
const SSH_FXP_VERSION: u8 = 2;
const SSH_FXP_OPEN: u8 = 3;
const SSH_FXP_CLOSE: u8 = 4;
const SSH_FXP_READ: u8 = 5;
const SSH_FXP_WRITE: u8 = 6;
const SSH_FXP_STAT: u8 = 17;
const SSH_FXP_OPENDIR: u8 = 11;
const SSH_FXP_READDIR: u8 = 12;
const SSH_FXP_REMOVE: u8 = 13;
const SSH_FXP_MKDIR: u8 = 14;
const SSH_FXP_RMDIR: u8 = 15;
const SSH_FXP_REALPATH: u8 = 16;
const SSH_FXP_RENAME: u8 = 18;
const SSH_FXP_STATUS: u8 = 101;
const SSH_FXP_HANDLE: u8 = 102;
const SSH_FXP_DATA: u8 = 103;
const SSH_FXP_NAME: u8 = 104;
const SSH_FXP_ATTRS: u8 = 105;

// Open flags.
const OPEN_READ: u32 = 0x1;
const OPEN_WRITE: u32 = 0x2;
const OPEN_CREAT: u32 = 0x8;
const OPEN_TRUNC: u32 = 0x10;

const CHUNK: usize = 64 * 1024;
const MAX_PACKET: usize = 16 * 1024 * 1024;
const STDERR_LIMIT: usize = 32 * 1024;
const PROGRESS_INTERVAL: Duration = Duration::from_millis(150);
// Segmented download tuning: large files split across worker connections so
// parallel SFTP reads finish sooner. The operator chooses 1–8 workers in
// Settings → File transfer; 1 turns segmentation off.
const SEGMENT_MIN_BYTES: u64 = 1024 * 1024;
const SEGMENT_UNIT_BYTES: u64 = 512 * 1024;
const DOWNLOAD_WORKERS_MIN: usize = 1;
const DOWNLOAD_WORKERS_MAX: usize = 8;
const DOWNLOAD_WORKERS_DEFAULT: usize = 4;
const MAX_DIFF_LINES: usize = 2000;
const DIFF_CONTEXT: usize = 3;
const MAX_EDIT_NAME: usize = 120;
// Cap the Myers trace so a pathological diff falls back to a whole-file
// replacement instead of allocating quadratic memory.
const MAX_DIFF_D: usize = 4000;
const MAX_DIFF_TRACE_CELLS: usize = 4_000_000;
const REQUEST_POLL_INTERVAL: Duration = Duration::from_millis(100);

// Folder search limits.
const MAX_SEARCH_QUERY_CHARS: usize = 200;
const SEARCH_QUERY_LOG_CHARS: usize = 80;
const MAX_SEARCH_RESULTS: usize = 200;
const MAX_SEARCH_DIRECTORIES: usize = 500;
const MAX_SEARCH_ENTRIES: usize = 20_000;
const MAX_SEARCH_DEPTH: usize = 10;
const SEARCH_TIME_BUDGET: Duration = Duration::from_secs(8);
const SEARCH_CANCEL_CHECK: usize = 32;
const SEARCH_TIME_CHECK: usize = 256;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

// ---------------------------------------------------------------------------
// Wire format helpers
// ---------------------------------------------------------------------------

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    put_u32(out, bytes.len() as u32);
    out.extend_from_slice(bytes);
}

fn put_str(out: &mut Vec<u8>, text: &str) {
    put_bytes(out, text.as_bytes());
}

fn encode_frame(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    put_u32(&mut out, (1 + payload.len()) as u32);
    out.push(kind);
    out.extend_from_slice(payload);
    out
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| "The remote server sent a malformed reply.".to_owned())?;
        if end > self.buf.len() {
            return Err("The remote server sent a malformed reply.".into());
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn u32(&mut self) -> Result<u32, String> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn u64(&mut self) -> Result<u64, String> {
        let bytes = self.take(8)?;
        let mut array = [0u8; 8];
        array.copy_from_slice(bytes);
        Ok(u64::from_be_bytes(array))
    }

    fn string(&mut self) -> Result<Vec<u8>, String> {
        let len = self.u32()? as usize;
        Ok(self.take(len)?.to_vec())
    }

    fn text(&mut self) -> Result<String, String> {
        String::from_utf8(self.string()?)
            .map_err(|_| "The remote server sent a malformed reply.".into())
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Attrs {
    size: Option<u64>,
    permissions: Option<u32>,
    mtime: Option<u32>,
}

fn parse_attrs(cursor: &mut Cursor) -> Result<Attrs, String> {
    let flags = cursor.u32()?;
    let mut attrs = Attrs::default();
    if flags & 0x1 != 0 {
        attrs.size = Some(cursor.u64()?);
    }
    if flags & 0x2 != 0 {
        let _uid = cursor.u32()?;
        let _gid = cursor.u32()?;
    }
    if flags & 0x4 != 0 {
        attrs.permissions = Some(cursor.u32()?);
    }
    if flags & 0x8 != 0 {
        let _atime = cursor.u32()?;
        attrs.mtime = Some(cursor.u32()?);
    }
    if flags & 0x10 != 0 {
        let count = cursor.u32()?;
        if count > 65_536 {
            return Err("The remote server sent a malformed reply.".into());
        }
        for _ in 0..count {
            let _kind = cursor.string()?;
            let _data = cursor.string()?;
        }
    }
    Ok(attrs)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct NameEntry {
    name: String,
    attrs: Attrs,
}

fn parse_name_payload(payload: &[u8]) -> Result<(u32, Vec<NameEntry>), String> {
    let mut cursor = Cursor::new(payload);
    let id = cursor.u32()?;
    let count = cursor.u32()?;
    if count > 1_000_000 {
        return Err("The remote server sent a malformed reply.".into());
    }
    let mut entries = Vec::with_capacity(count.min(1024) as usize);
    for _ in 0..count {
        // SFTP names are arbitrary byte strings. Read both name fields as bytes
        // so an unrepresentable name never tears down the whole connection.
        let name_bytes = cursor.string()?;
        let _long_name = cursor.string()?;
        let attrs = parse_attrs(&mut cursor)?;
        if let Ok(name) = String::from_utf8(name_bytes) {
            entries.push(NameEntry { name, attrs });
        }
    }
    Ok((id, entries))
}

struct StatusReply {
    id: u32,
    code: u32,
    message: String,
}

fn parse_status_payload(payload: &[u8]) -> Result<StatusReply, String> {
    let mut cursor = Cursor::new(payload);
    let id = cursor.u32()?;
    let code = cursor.u32()?;
    let message = if cursor.remaining() >= 4 {
        cursor.text().unwrap_or_default()
    } else {
        String::new()
    };
    Ok(StatusReply { id, code, message })
}

fn status_message(code: u32, detail: &str) -> String {
    match code {
        0 => "Success".into(),
        1 => "End of file".into(),
        2 => "No such file or directory".into(),
        3 => "Permission denied".into(),
        4 => "Failure".into(),
        5 => "Bad message".into(),
        6 => "No connection".into(),
        7 => "Connection lost".into(),
        8 => "Operation unsupported".into(),
        9 => "Invalid handle".into(),
        10 => "No such path".into(),
        11 => "The remote file already exists".into(),
        12 => "No such process".into(),
        13 => "Directory not empty".into(),
        14 => "Unsupported file operation".into(),
        15 => "Invalid parameter".into(),
        _ => {
            if detail.is_empty() {
                format!("Remote file operation failed (status {code})")
            } else {
                format!("Remote file operation failed (status {code}): {detail}")
            }
        }
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

// ---------------------------------------------------------------------------
// Path validation
// ---------------------------------------------------------------------------

fn validate_remote_path(path: &str) -> Result<(), String> {
    if path.is_empty() {
        return Err("Enter a remote path.".into());
    }
    if path.len() > 4096 || path.chars().any(char::is_control) {
        return Err("The remote path contains characters that are not allowed.".into());
    }
    Ok(())
}

fn valid_file_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name.len() <= 255
        && !name.chars().any(|ch| {
            ch.is_control() || matches!(ch, '/' | '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*')
        })
}

fn validate_local_path(path: &str) -> Result<PathBuf, String> {
    if path.is_empty() || path.chars().any(char::is_control) {
        return Err("Enter a valid local file path.".into());
    }
    let path_buf = PathBuf::from(path);
    if !path_buf.is_absolute() {
        return Err("Choose a full local file path.".into());
    }
    let name = path_buf
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| "Enter a valid local file name.".to_owned())?;
    if !valid_file_name(name) {
        return Err("The local file name is not valid.".into());
    }
    Ok(path_buf)
}

fn is_reserved_windows_name(name: &str) -> bool {
    let stem = name
        .split('.')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_uppercase();
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.as_bytes()[3].is_ascii_digit()
            && stem.as_bytes()[3] != b'0')
}

/// Turn a remote file name into a single safe local basename.
fn sanitize_file_name(remote_path: &str) -> String {
    let base = remote_path
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or("");
    if base.is_empty() || base == "." || base == ".." {
        return "file".into();
    }
    let mut cleaned = String::with_capacity(base.len());
    for ch in base.chars() {
        let mapped = if ch.is_control()
            || matches!(ch, '/' | '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*')
        {
            '_'
        } else {
            ch
        };
        cleaned.push(mapped);
        if cleaned.chars().count() >= MAX_EDIT_NAME {
            break;
        }
    }
    let trimmed = cleaned.trim_end_matches([' ', '.']).trim_start();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        return "file".into();
    }
    if is_reserved_windows_name(trimmed) {
        return format!("_{trimmed}");
    }
    trimmed.to_owned()
}

// ---------------------------------------------------------------------------
// SFTP connection
// ---------------------------------------------------------------------------

enum Reply {
    Ok,
    Handle(Vec<u8>),
    Data(Vec<u8>),
    Name(Vec<NameEntry>),
    Attrs(Attrs),
}

enum Fail {
    Status(u32, String),
    Closed(String),
    Interrupted,
}

impl Fail {
    fn message(self) -> String {
        match self {
            Self::Status(code, detail) => status_message(code, &detail),
            Self::Closed(message) => message,
            Self::Interrupted => "The file transfer was cancelled.".into(),
        }
    }
}

const UNEXPECTED_REPLY: &str = "The remote server sent an unexpected file transfer reply.";

/// Kill handle for the OpenSSH child, separate from the operation mutex so a
/// window close or cancelled transfer can unblock a stalled read.
struct ConnectionKiller {
    child: Mutex<Child>,
}

impl ConnectionKiller {
    fn kill(&self) {
        if let Ok(mut child) = self.child.lock() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

pub struct Connection {
    killer: Arc<ConnectionKiller>,
    stdin: ChildStdin,
    packets: mpsc::Receiver<Vec<u8>>,
    stdout_thread: Option<thread::JoinHandle<()>>,
    stderr_thread: Option<thread::JoinHandle<()>>,
    stderr: Arc<Mutex<String>>,
    next_id: u32,
    _askpass: Option<Askpass>,
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// A connection shared by the application, with a lock-free kill handle.
#[derive(Clone)]
struct SharedConnection {
    connection: Arc<Mutex<Connection>>,
    killer: Arc<ConnectionKiller>,
}

impl SharedConnection {
    fn new(connection: Connection) -> Self {
        let killer = Arc::clone(&connection.killer);
        Self {
            connection: Arc::new(Mutex::new(connection)),
            killer,
        }
    }

    fn kill(&self) {
        self.killer.kill();
    }

    fn lock(&self) -> std::sync::LockResult<std::sync::MutexGuard<'_, Connection>> {
        self.connection.lock()
    }
}

impl std::ops::Deref for SharedConnection {
    type Target = Mutex<Connection>;

    fn deref(&self) -> &Self::Target {
        &self.connection
    }
}

enum PacketWait {
    Interrupted,
    Closed,
}

fn wait_for_packet(
    packets: &mpsc::Receiver<Vec<u8>>,
    flags: &[&AtomicBool],
) -> Result<Vec<u8>, PacketWait> {
    loop {
        if flags.iter().any(|flag| flag.load(Ordering::Relaxed)) {
            return Err(PacketWait::Interrupted);
        }
        match packets.recv_timeout(REQUEST_POLL_INTERVAL) {
            Ok(packet) => return Ok(packet),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => return Err(PacketWait::Closed),
        }
    }
}

impl Connection {
    fn shutdown(&mut self) {
        self.killer.kill();
        if let Some(handle) = self.stderr_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.stdout_thread.take() {
            let _ = handle.join();
        }
    }

    fn stderr_text(&self) -> String {
        self.stderr
            .lock()
            .map(|text| text.trim().to_owned())
            .unwrap_or_default()
    }

    /// Stop the child, gather whatever OpenSSH wrote to stderr, and combine it
    /// with the fallback explanation.
    fn close_and_collect(&mut self, fallback: &str) -> String {
        self.shutdown();
        let stderr = self.stderr_text();
        if stderr.is_empty() {
            fallback.to_owned()
        } else {
            format!("{fallback} {stderr}")
        }
    }

    fn write_frame_raw(&mut self, kind: u8, payload: &[u8]) -> Result<(), std::io::Error> {
        let bytes = encode_frame(kind, payload);
        self.stdin.write_all(&bytes)?;
        self.stdin.flush()
    }

    fn handshake(&mut self) -> Result<(), String> {
        let mut payload = Vec::new();
        put_u32(&mut payload, 3);
        if self.write_frame_raw(SSH_FXP_INIT, &payload).is_err() {
            let message = self.close_and_collect("Could not start the file transfer session.");
            return Err(message);
        }
        loop {
            match self.packets.recv() {
                Ok(packet) if packet.is_empty() => continue,
                Ok(packet) => {
                    if packet[0] != SSH_FXP_VERSION {
                        let message = self.close_and_collect(
                            "The remote server did not answer with an SFTP version.",
                        );
                        return Err(message);
                    }
                    let mut cursor = Cursor::new(&packet[1..]);
                    let version = cursor.u32().map_err(|_| {
                        "The remote server sent an invalid SFTP version reply.".to_owned()
                    })?;
                    if version != 3 {
                        let message = self.close_and_collect(&format!(
                            "The remote server offered SFTP version {version}; version 3 is required."
                        ));
                        return Err(message);
                    }
                    return Ok(());
                }
                Err(_) => {
                    let message =
                        self.close_and_collect("Could not open the file transfer channel.");
                    return Err(message);
                }
            }
        }
    }

    fn request(&mut self, kind: u8, payload: Vec<u8>) -> Result<Reply, Fail> {
        self.request_interruptible(kind, payload, &[])
    }

    fn request_interruptible(
        &mut self,
        kind: u8,
        payload: Vec<u8>,
        flags: &[&AtomicBool],
    ) -> Result<Reply, Fail> {
        self.next_id = self.next_id.wrapping_add(1);
        if self.next_id == 0 {
            self.next_id = 1;
        }
        let id = self.next_id;
        let mut body = Vec::with_capacity(4 + payload.len());
        put_u32(&mut body, id);
        body.extend_from_slice(&payload);
        if self.write_frame_raw(kind, &body).is_err() {
            let message = self.close_and_collect("The file transfer connection was closed.");
            return Err(Fail::Closed(message));
        }
        loop {
            let packet = match wait_for_packet(&self.packets, flags) {
                Ok(packet) => packet,
                Err(PacketWait::Interrupted) => return Err(Fail::Interrupted),
                Err(PacketWait::Closed) => {
                    let message =
                        self.close_and_collect("The file transfer connection was closed.");
                    return Err(Fail::Closed(message));
                }
            };
            if packet.is_empty() {
                continue;
            }
            let reply_type = packet[0];
            let reply_payload = &packet[1..];
            match reply_type {
                SSH_FXP_STATUS => {
                    let status = match parse_status_payload(reply_payload) {
                        Ok(status) => status,
                        Err(_) => {
                            let message = self.close_and_collect(UNEXPECTED_REPLY);
                            return Err(Fail::Closed(message));
                        }
                    };
                    if status.id != id {
                        continue;
                    }
                    if status.code == 0 {
                        return Ok(Reply::Ok);
                    }
                    return Err(Fail::Status(status.code, status.message));
                }
                SSH_FXP_HANDLE => {
                    let mut cursor = Cursor::new(reply_payload);
                    let reply_id = match cursor.u32() {
                        Ok(value) => value,
                        Err(_) => {
                            let message = self.close_and_collect(UNEXPECTED_REPLY);
                            return Err(Fail::Closed(message));
                        }
                    };
                    if reply_id != id {
                        continue;
                    }
                    match cursor.string() {
                        Ok(handle) => return Ok(Reply::Handle(handle)),
                        Err(_) => {
                            let message = self.close_and_collect(UNEXPECTED_REPLY);
                            return Err(Fail::Closed(message));
                        }
                    }
                }
                SSH_FXP_DATA => {
                    let mut cursor = Cursor::new(reply_payload);
                    let reply_id = match cursor.u32() {
                        Ok(value) => value,
                        Err(_) => {
                            let message = self.close_and_collect(UNEXPECTED_REPLY);
                            return Err(Fail::Closed(message));
                        }
                    };
                    if reply_id != id {
                        continue;
                    }
                    match cursor.string() {
                        Ok(data) => return Ok(Reply::Data(data)),
                        Err(_) => {
                            let message = self.close_and_collect(UNEXPECTED_REPLY);
                            return Err(Fail::Closed(message));
                        }
                    }
                }
                SSH_FXP_NAME => match parse_name_payload(reply_payload) {
                    Ok((reply_id, entries)) if reply_id == id => {
                        return Ok(Reply::Name(entries));
                    }
                    Ok(_) => continue,
                    Err(_) => {
                        let message = self.close_and_collect(UNEXPECTED_REPLY);
                        return Err(Fail::Closed(message));
                    }
                },
                SSH_FXP_ATTRS => {
                    let mut cursor = Cursor::new(reply_payload);
                    let reply_id = match cursor.u32() {
                        Ok(value) => value,
                        Err(_) => {
                            let message = self.close_and_collect(UNEXPECTED_REPLY);
                            return Err(Fail::Closed(message));
                        }
                    };
                    if reply_id != id {
                        continue;
                    }
                    match parse_attrs(&mut cursor) {
                        Ok(attrs) => return Ok(Reply::Attrs(attrs)),
                        Err(_) => {
                            let message = self.close_and_collect(UNEXPECTED_REPLY);
                            return Err(Fail::Closed(message));
                        }
                    }
                }
                _ => continue,
            }
        }
    }

    fn realpath(&mut self, path: &str) -> Result<String, String> {
        self.realpath_with_flags(path, &[])
    }

    fn realpath_with_flags(&mut self, path: &str, flags: &[&AtomicBool]) -> Result<String, String> {
        let mut payload = Vec::new();
        put_str(&mut payload, path);
        match self
            .request_interruptible(SSH_FXP_REALPATH, payload, flags)
            .map_err(Fail::message)?
        {
            Reply::Name(entries) => entries
                .into_iter()
                .next()
                .map(|entry| entry.name)
                .ok_or_else(|| "The remote server could not resolve the path.".to_owned()),
            _ => Err(UNEXPECTED_REPLY.into()),
        }
    }

    fn opendir(&mut self, path: &str) -> Result<Vec<u8>, String> {
        self.opendir_with_flags(path, &[])
    }

    fn opendir_with_flags(&mut self, path: &str, flags: &[&AtomicBool]) -> Result<Vec<u8>, String> {
        let mut payload = Vec::new();
        put_str(&mut payload, path);
        match self
            .request_interruptible(SSH_FXP_OPENDIR, payload, flags)
            .map_err(Fail::message)?
        {
            Reply::Handle(handle) => Ok(handle),
            _ => Err(UNEXPECTED_REPLY.into()),
        }
    }

    fn readdir_page(&mut self, handle: &[u8]) -> Result<Option<Vec<NameEntry>>, String> {
        self.readdir_page_with_flags(handle, &[])
    }

    fn readdir_page_with_flags(
        &mut self,
        handle: &[u8],
        flags: &[&AtomicBool],
    ) -> Result<Option<Vec<NameEntry>>, String> {
        let mut payload = Vec::new();
        put_bytes(&mut payload, handle);
        match self.request_interruptible(SSH_FXP_READDIR, payload, flags) {
            Ok(Reply::Name(entries)) => Ok(Some(entries)),
            Ok(_) => Err(UNEXPECTED_REPLY.into()),
            Err(Fail::Status(1, _)) => Ok(None),
            Err(err) => Err(err.message()),
        }
    }

    fn close_handle(&mut self, handle: &[u8]) -> Result<(), String> {
        self.close_handle_with_flags(handle, &[])
    }

    fn close_handle_with_flags(
        &mut self,
        handle: &[u8],
        flags: &[&AtomicBool],
    ) -> Result<(), String> {
        let mut payload = Vec::new();
        put_bytes(&mut payload, handle);
        match self
            .request_interruptible(SSH_FXP_CLOSE, payload, flags)
            .map_err(Fail::message)?
        {
            Reply::Ok => Ok(()),
            _ => Err(UNEXPECTED_REPLY.into()),
        }
    }

    fn open(&mut self, path: &str, flags: u32) -> Result<Vec<u8>, String> {
        self.open_interruptible(path, flags, &[])
    }

    fn open_interruptible(
        &mut self,
        path: &str,
        flags: u32,
        wait_flags: &[&AtomicBool],
    ) -> Result<Vec<u8>, String> {
        let mut payload = Vec::new();
        put_str(&mut payload, path);
        put_u32(&mut payload, flags);
        put_u32(&mut payload, 0);
        match self
            .request_interruptible(SSH_FXP_OPEN, payload, wait_flags)
            .map_err(Fail::message)?
        {
            Reply::Handle(handle) => Ok(handle),
            _ => Err(UNEXPECTED_REPLY.into()),
        }
    }

    fn open_read(&mut self, path: &str) -> Result<Option<Vec<u8>>, String> {
        self.open_read_with_flags(path, &[])
    }

    fn open_read_with_flags(
        &mut self,
        path: &str,
        flags: &[&AtomicBool],
    ) -> Result<Option<Vec<u8>>, String> {
        let mut payload = Vec::new();
        put_str(&mut payload, path);
        put_u32(&mut payload, OPEN_READ);
        put_u32(&mut payload, 0);
        match self.request_interruptible(SSH_FXP_OPEN, payload, flags) {
            Ok(Reply::Handle(handle)) => Ok(Some(handle)),
            Ok(_) => Err(UNEXPECTED_REPLY.into()),
            Err(Fail::Status(2, _)) | Err(Fail::Status(10, _)) => Ok(None),
            Err(err) => Err(err.message()),
        }
    }

    fn read_chunk(
        &mut self,
        handle: &[u8],
        offset: u64,
        len: u32,
    ) -> Result<Option<Vec<u8>>, String> {
        self.read_chunk_with_flags(handle, offset, len, &[])
    }

    fn read_chunk_with_flags(
        &mut self,
        handle: &[u8],
        offset: u64,
        len: u32,
        flags: &[&AtomicBool],
    ) -> Result<Option<Vec<u8>>, String> {
        let mut payload = Vec::new();
        put_bytes(&mut payload, handle);
        put_u64(&mut payload, offset);
        put_u32(&mut payload, len);
        match self.request_interruptible(SSH_FXP_READ, payload, flags) {
            Ok(Reply::Data(data)) if data.is_empty() => Ok(None),
            Ok(Reply::Data(data)) => Ok(Some(data)),
            Ok(_) => Err(UNEXPECTED_REPLY.into()),
            Err(Fail::Status(1, _)) => Ok(None),
            Err(err) => Err(err.message()),
        }
    }

    fn write_chunk(&mut self, handle: &[u8], offset: u64, data: &[u8]) -> Result<(), String> {
        self.write_chunk_with_flags(handle, offset, data, &[])
    }

    fn write_chunk_with_flags(
        &mut self,
        handle: &[u8],
        offset: u64,
        data: &[u8],
        wait_flags: &[&AtomicBool],
    ) -> Result<(), String> {
        let mut payload = Vec::with_capacity(handle.len() + 12 + data.len());
        put_bytes(&mut payload, handle);
        put_u64(&mut payload, offset);
        put_bytes(&mut payload, data);
        match self
            .request_interruptible(SSH_FXP_WRITE, payload, wait_flags)
            .map_err(Fail::message)?
        {
            Reply::Ok => Ok(()),
            _ => Err(UNEXPECTED_REPLY.into()),
        }
    }

    fn stat_attrs(&mut self, path: &str) -> Result<Option<Attrs>, String> {
        self.stat_attrs_with_flags(path, &[])
    }

    fn stat_attrs_with_flags(
        &mut self,
        path: &str,
        flags: &[&AtomicBool],
    ) -> Result<Option<Attrs>, String> {
        let mut payload = Vec::new();
        put_str(&mut payload, path);
        match self.request_interruptible(SSH_FXP_STAT, payload, flags) {
            Ok(Reply::Attrs(attrs)) => Ok(Some(attrs)),
            Ok(_) => Err(UNEXPECTED_REPLY.into()),
            Err(Fail::Status(2, _)) | Err(Fail::Status(10, _)) => Ok(None),
            Err(err) => Err(err.message()),
        }
    }

    fn mkdir(&mut self, path: &str) -> Result<(), String> {
        let mut payload = Vec::new();
        put_str(&mut payload, path);
        put_u32(&mut payload, 0);
        match self
            .request(SSH_FXP_MKDIR, payload)
            .map_err(Fail::message)?
        {
            Reply::Ok => Ok(()),
            _ => Err(UNEXPECTED_REPLY.into()),
        }
    }

    fn remove_file(&mut self, path: &str) -> Result<(), String> {
        let mut payload = Vec::new();
        put_str(&mut payload, path);
        match self
            .request(SSH_FXP_REMOVE, payload)
            .map_err(Fail::message)?
        {
            Reply::Ok => Ok(()),
            _ => Err(UNEXPECTED_REPLY.into()),
        }
    }

    fn rmdir(&mut self, path: &str) -> Result<(), String> {
        let mut payload = Vec::new();
        put_str(&mut payload, path);
        match self
            .request(SSH_FXP_RMDIR, payload)
            .map_err(Fail::message)?
        {
            Reply::Ok => Ok(()),
            _ => Err(UNEXPECTED_REPLY.into()),
        }
    }

    fn rename(&mut self, from: &str, to: &str) -> Result<(), String> {
        let mut payload = Vec::new();
        put_str(&mut payload, from);
        put_str(&mut payload, to);
        match self
            .request(SSH_FXP_RENAME, payload)
            .map_err(Fail::message)?
        {
            Reply::Ok => Ok(()),
            _ => Err(UNEXPECTED_REPLY.into()),
        }
    }
}

fn spawn_pipe(
    mut command: Command,
    askpass: Option<Askpass>,
    host: &str,
) -> Result<Connection, String> {
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = command.spawn().map_err(|err| {
        format!(
            "Could not start the OpenSSH client for the file transfer channel to {host}. Check that ssh is installed and available. ({err})"
        )
    })?;
    let stdin = match child.stdin.take() {
        Some(stdin) => stdin,
        None => {
            let _ = child.kill();
            return Err("Could not open the file transfer input pipe.".into());
        }
    };
    let mut stdout = match child.stdout.take() {
        Some(stdout) => stdout,
        None => {
            let _ = child.kill();
            return Err("Could not open the file transfer output pipe.".into());
        }
    };
    let mut stderr_pipe = match child.stderr.take() {
        Some(stderr) => stderr,
        None => {
            let _ = child.kill();
            return Err("Could not read the OpenSSH error output.".into());
        }
    };

    let stderr = Arc::new(Mutex::new(String::new()));
    let stderr_sink = Arc::clone(&stderr);
    let stderr_thread = match thread::Builder::new()
        .name("sftp-stderr".into())
        .spawn(move || {
            let mut buffer = [0u8; 4096];
            loop {
                match stderr_pipe.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(len) => {
                        if let Ok(mut text) = stderr_sink.lock()
                            && text.len() < STDERR_LIMIT
                        {
                            let take = len.min(STDERR_LIMIT - text.len());
                            text.push_str(&String::from_utf8_lossy(&buffer[..take]));
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        }) {
        Ok(handle) => handle,
        Err(err) => {
            let _ = child.kill();
            return Err(format!("Could not start reading OpenSSH errors: {err}"));
        }
    };

    let (sender, packets) = mpsc::channel();
    let stdout_thread = match thread::Builder::new()
        .name("sftp-reader".into())
        .spawn(move || {
            loop {
                let mut header = [0u8; 4];
                if stdout.read_exact(&mut header).is_err() {
                    break;
                }
                let len = u32::from_be_bytes(header) as usize;
                if len == 0 || len > MAX_PACKET {
                    break;
                }
                let mut body = vec![0u8; len];
                if stdout.read_exact(&mut body).is_err() {
                    break;
                }
                if sender.send(body).is_err() {
                    break;
                }
            }
        }) {
        Ok(handle) => handle,
        Err(err) => {
            let _ = child.kill();
            return Err(format!(
                "Could not start reading the file transfer channel: {err}"
            ));
        }
    };

    let killer = Arc::new(ConnectionKiller {
        child: Mutex::new(child),
    });
    Ok(Connection {
        killer,
        stdin,
        packets,
        stdout_thread: Some(stdout_thread),
        stderr_thread: Some(stderr_thread),
        stderr,
        next_id: 0,
        _askpass: askpass,
    })
}

fn open_connection(
    build: impl Fn(bool) -> Result<(Command, Option<Askpass>), String>,
    host: &str,
) -> Result<Connection, String> {
    let (command, askpass) = build(false)?;
    let legacy_retry = !command
        .get_args()
        .any(|arg| arg.to_string_lossy().starts_with("HostKeyAlgorithms="));
    let mut connection = spawn_pipe(command, askpass, host)?;
    match connection.handshake() {
        Ok(()) => Ok(connection),
        Err(first) => {
            if legacy_retry && first.contains(ssh::LEGACY_HOST_KEY_MARKER) {
                diagnostics::info_message(
                    "sftp",
                    format!(
                        "{host}: server offers only legacy host keys; retrying once with ssh-rsa"
                    ),
                );
                let (command, askpass) = build(true)?;
                let mut retry = spawn_pipe(command, askpass, host)?;
                retry.handshake()?;
                Ok(retry)
            } else {
                Err(first)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Application state
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct RemoteEdit {
    connection_id: Uuid,
    remote_path: String,
    local_path: PathBuf,
    original_path: PathBuf,
    original_sha256: String,
    temp_dir: PathBuf,
    file_name: String,
}

#[derive(Clone)]
struct ConnectionTemplate {
    endpoint: Endpoint,
    use_vault: bool,
    kex: Option<String>,
    host_keys: Option<String>,
    host: String,
}

#[derive(Default)]
struct TransferState {
    connections: HashMap<Uuid, SharedConnection>,
    cancellations: HashMap<Uuid, Arc<AtomicBool>>,
    edits: HashMap<Uuid, RemoteEdit>,
    /// Askpass prompts waiting for an answer from the File transfer pane.
    prompts: HashMap<Uuid, mpsc::Sender<Option<String>>>,
    /// Authentication details for opening extra download worker connections.
    templates: HashMap<Uuid, ConnectionTemplate>,
    /// In-memory answers the operator gave to manual askpass prompts, keyed
    /// by the prompt text without its trailing newline.
    prompt_cache: HashMap<String, String>,
}

#[derive(Clone, Default)]
pub struct Transfers {
    inner: Arc<Mutex<TransferState>>,
}

impl Transfers {
    fn connection(&self, connection_id: &str) -> Result<SharedConnection, String> {
        let id = Uuid::parse_str(connection_id.trim())
            .map_err(|_| "The file transfer connection was closed.".to_owned())?;
        let state = self.inner.lock().map_err(|err| err.to_string())?;
        state
            .connections
            .get(&id)
            .cloned()
            .ok_or_else(|| "The file transfer connection was closed.".to_owned())
    }

    fn register_job(&self, job_id: &str) -> Result<(Uuid, Arc<AtomicBool>), String> {
        let id = Uuid::parse_str(job_id.trim())
            .map_err(|_| "The transfer job could not be started.".to_owned())?;
        let flag = Arc::new(AtomicBool::new(false));
        let mut state = self.inner.lock().map_err(|err| err.to_string())?;
        if state.cancellations.contains_key(&id) {
            return Err("This transfer is already running.".into());
        }
        state.cancellations.insert(id, flag.clone());
        Ok((id, flag))
    }

    fn finish_job(&self, id: Uuid) {
        if let Ok(mut state) = self.inner.lock() {
            state.cancellations.remove(&id);
        }
    }

    fn connection_template(&self, connection_id: &Uuid) -> Option<ConnectionTemplate> {
        self.inner
            .lock()
            .ok()
            .and_then(|state| state.templates.get(connection_id).cloned())
    }

    fn connection_alive(&self, connection_id: &Uuid) -> bool {
        self.inner
            .lock()
            .map(|state| state.connections.contains_key(connection_id))
            .unwrap_or(false)
    }

    fn cached_prompt(&self, prompt: &str) -> Option<String> {
        let key = prompt.trim_end();
        self.inner
            .lock()
            .ok()
            .and_then(|state| state.prompt_cache.get(key).cloned())
    }

    fn remember_prompt(&self, prompt: &str, answer: &str) {
        if answer.is_empty() {
            return;
        }
        if let Ok(mut state) = self.inner.lock() {
            state
                .prompt_cache
                .insert(prompt.trim_end().to_owned(), answer.to_owned());
        }
    }

    fn clear_prompts(&self) {
        if let Ok(mut state) = self.inner.lock() {
            state.prompt_cache.clear();
        }
    }

    /// Close every file transfer connection and clean up remote-edit folders
    /// (called when the app window is destroyed).
    pub fn close_all(&self) {
        let (connections, edits) = match self.inner.lock() {
            Ok(mut state) => {
                for flag in state.cancellations.values() {
                    flag.store(true, Ordering::Relaxed);
                }
                state.cancellations.clear();
                // Dropping the senders ends any prompt waiting for an answer.
                state.prompts.clear();
                state.templates.clear();
                (
                    std::mem::take(&mut state.connections),
                    std::mem::take(&mut state.edits),
                )
            }
            Err(_) => return,
        };
        self.clear_prompts();
        if !connections.is_empty() {
            diagnostics::info_message(
                "sftp",
                format!(
                    "Closing {} file transfer connection(s) because the window closed",
                    connections.len()
                ),
            );
        }
        for connection in connections.values() {
            // Kill each child first without taking its operation mutex so a
            // stalled request is interrupted and releases the lock.
            connection.kill();
        }
        for connection in connections.into_values() {
            if let Ok(mut connection) = connection.connection.lock() {
                connection.shutdown();
            }
        }
        for edit in edits.into_values() {
            let _ = fs::remove_dir_all(&edit.temp_dir);
        }
    }
}

struct JobGuard<'a> {
    transfers: &'a Transfers,
    id: Uuid,
}

impl Drop for JobGuard<'_> {
    fn drop(&mut self) {
        self.transfers.finish_job(self.id);
    }
}

fn with_connection<T>(
    connection: &Mutex<Connection>,
    action: impl FnOnce(&mut Connection) -> Result<T, String>,
) -> Result<T, String> {
    let mut guard = connection.lock().map_err(|err| err.to_string())?;
    action(&mut guard)
}

// ---------------------------------------------------------------------------
// Serialisable IPC types
// ---------------------------------------------------------------------------

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SftpConnection {
    id: String,
    home: String,
}

/// An OpenSSH authentication prompt waiting for the operator's answer.
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct SftpAuthPrompt {
    id: String,
    host: String,
    prompt: String,
    secret: bool,
}

/// Forward an askpass prompt from a manual transfer connection to the pane.
/// Answers already given on the main connection are reused from the in-memory
/// prompt cache so extra download workers can sign in without more dialogs;
/// with `cache_only` an uncached prompt fails the worker immediately. The
/// answer reaches only the askpass helper's stdout and is never logged.
fn auth_prompt_provider(
    app: tauri::AppHandle,
    transfers: Transfers,
    host: String,
    cache_only: bool,
) -> askpass::PromptAnswer {
    Arc::new(move |prompt: &str, hint: u8, timeout: Duration| {
        if let Some(answer) = transfers.cached_prompt(prompt) {
            return Some(answer);
        }
        if cache_only {
            return None;
        }
        let id = Uuid::new_v4();
        let (sender, receiver) = mpsc::channel();
        {
            let Ok(mut state) = transfers.inner.lock() else {
                return None;
            };
            state.prompts.insert(id, sender);
        }
        let request = SftpAuthPrompt {
            id: id.to_string(),
            host: host.clone(),
            prompt: prompt.to_owned(),
            secret: hint != 2,
        };
        let answered = app.emit("sftp-auth-prompt", &request).is_ok();
        let answer = if answered {
            receiver.recv_timeout(timeout).ok().flatten()
        } else {
            None
        };
        if let Ok(mut state) = transfers.inner.lock() {
            state.prompts.remove(&id);
        }
        let answer = answer.filter(|text| {
            !text.is_empty()
                && text.len() <= 1023
                && !text.bytes().any(|byte| [0, b'\r', b'\n'].contains(&byte))
        });
        if let Some(text) = &answer {
            transfers.remember_prompt(prompt, text);
        }
        answer
    })
}

/// Answer (or cancel) the authentication prompt shown for a manual transfer
/// connection. A `None` answer cancels the prompt and the pending sign-in.
#[tauri::command]
pub fn sftp_answer_prompt(
    state: tauri::State<'_, Transfers>,
    prompt_id: String,
    answer: Option<String>,
) -> Result<(), String> {
    let response = match answer {
        Some(text) if text.is_empty() => return Err("Enter a response or Cancel.".into()),
        Some(text) if text.len() > 1023 => {
            return Err("Use a response of at most 1,023 characters.".into());
        }
        Some(text) if text.bytes().any(|byte| [0, b'\r', b'\n'].contains(&byte)) => {
            return Err("The response cannot contain control characters.".into());
        }
        other => other,
    };
    let id = Uuid::parse_str(prompt_id.trim())
        .map_err(|_| "The authentication prompt is no longer waiting.".to_owned())?;
    let sender = state
        .inner
        .lock()
        .map_err(|err| err.to_string())?
        .prompts
        .remove(&id)
        .ok_or("The authentication prompt is no longer waiting.")?;
    let _ = sender.send(response);
    Ok(())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SftpEntry {
    name: String,
    kind: String,
    size: u64,
    modified: Option<u64>,
    permissions: Option<u32>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SftpListing {
    path: String,
    entries: Vec<SftpEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SftpSearchHit {
    path: String,
    name: String,
    kind: String,
    size: u64,
    modified: Option<u64>,
    permissions: Option<u32>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SftpSearchResult {
    items: Vec<SftpSearchHit>,
    truncated: bool,
    cancelled: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SftpTransferOptions {
    job_id: String,
    #[serde(default)]
    resume: bool,
    #[serde(default)]
    overwrite: bool,
    /// Parallel download connections (Settings → File transfer, 1–8). Absent
    /// or out of range falls back to the default / nearest bound.
    #[serde(default)]
    workers: Option<u8>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SftpTransferProgress {
    event: String,
    transferred: u64,
    total: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SftpTransferResult {
    status: String,
    path: String,
    size: u64,
    sha256: String,
    resumed_from: u64,
    transferred: u64,
    total: u64,
}

impl SftpTransferResult {
    fn done(path: &str, total: u64, sha256: String, resumed_from: u64) -> Self {
        Self {
            status: "done".into(),
            path: path.to_owned(),
            size: total,
            sha256,
            resumed_from,
            transferred: total,
            total,
        }
    }

    fn cancelled(path: &str, total: u64, resumed_from: u64, transferred: u64) -> Self {
        Self {
            status: "cancelled".into(),
            path: path.to_owned(),
            size: total,
            sha256: String::new(),
            resumed_from,
            transferred,
            total,
        }
    }

    fn exists(path: &str, size: u64) -> Self {
        Self {
            status: "exists".into(),
            path: path.to_owned(),
            size,
            sha256: String::new(),
            resumed_from: 0,
            transferred: 0,
            total: 0,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteEditSession {
    edit_id: String,
    remote_path: String,
    local_path: String,
    file_name: String,
    size: u64,
    sha256: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteEditStatus {
    local_changed: bool,
    remote_changed: bool,
    local_size: u64,
    local_sha256: String,
    remote_size: Option<u64>,
    remote_sha256: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteEditDiff {
    binary: bool,
    lines: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteEditSaveResult {
    status: String,
    sha256: String,
    size: u64,
}

fn send_progress(
    channel: &Channel<SftpTransferProgress>,
    event: &str,
    transferred: u64,
    total: u64,
) {
    let _ = channel.send(SftpTransferProgress {
        event: event.to_owned(),
        transferred,
        total,
    });
}

// ---------------------------------------------------------------------------
// Connection commands
// ---------------------------------------------------------------------------

#[tauri::command]
pub async fn sftp_connect(
    app: tauri::AppHandle,
    endpoint: Option<Endpoint>,
    use_vault: bool,
    profile_id: Option<Uuid>,
) -> Result<SftpConnection, String> {
    tauri::async_runtime::spawn_blocking(move || {
        connect_blocking(app, endpoint, use_vault, profile_id)
    })
    .await
    .map_err(|_| "Could not open the file transfer connection.".to_owned())?
}

fn connect_blocking(
    app: tauri::AppHandle,
    endpoint: Option<Endpoint>,
    use_vault: bool,
    profile_id: Option<Uuid>,
) -> Result<SftpConnection, String> {
    let mut endpoint = ssh::session_endpoint(use_vault, profile_id, endpoint, |profile| {
        app.state::<crate::profiles::Profiles>()
            .saved_endpoint(profile)
    })?
    .validated()
    .map_err(|err| {
        diagnostics::warn("sftp", &err);
        err
    })?;
    let host = endpoint.host.clone();
    let transfers = app.state::<Transfers>().inner().clone();
    // A new connection starts with a clean in-memory prompt cache so answers
    // from an earlier device or sign-in cannot be reused silently.
    transfers.clear_prompts();
    diagnostics::info_message(
        "sftp",
        format!(
            "Opening file transfer connection to {}@{}:{} (saved login: {})",
            if endpoint.username.is_empty() {
                "-"
            } else {
                &endpoint.username
            },
            endpoint.host,
            endpoint.port.unwrap_or(22),
            use_vault
        ),
    );
    let kex = endpoint
        .resolved_kex(crate::post_quantum::capabilities())
        .map_err(|err| {
            diagnostics::warn("sftp", &err);
            err
        })?;
    let host_keys = endpoint
        .resolved_host_keys(crate::post_quantum::capabilities())
        .map_err(|err| {
            diagnostics::warn("sftp", &err);
            err
        })?;
    let template_kex = kex.clone();
    let template_host_keys = host_keys.clone();
    let confirm = ssh::host_key_confirmation(app.clone(), host.clone(), "sftp");
    let password = if use_vault {
        let id = endpoint
            .credential_id
            .ok_or("This device no longer has a saved login.")?;
        if endpoint.has_jump_host() {
            return Err("Use a manual connection for a device with a jump host.".into());
        }
        let (username, password) =
            app.state::<crate::vault::Vault>()
                .resolve(id)
                .map_err(|err| {
                    diagnostics::warn("sftp", format!("Saved login for {}: {err}", endpoint.host));
                    err
                })?;
        if !username.is_empty() {
            endpoint.username = username;
        }
        if endpoint.username.is_empty() {
            return Err("Enter an SSH username in the device or the saved login.".into());
        }
        password
    } else {
        if ssh::needs_ssh_username(SessionKind::Ssh, &endpoint.username) {
            return Err("Enter an SSH username.".into());
        }
        // Manual connections keep an empty vault password (it never matches a
        // prompt); their password, passphrase, and keyboard-interactive
        // prompts are forwarded to the operator through the pane.
        Zeroizing::new(String::new())
    };
    let prompt_answer: Option<askpass::PromptAnswer> = if use_vault {
        None
    } else {
        Some(auth_prompt_provider(
            app.clone(),
            transfers.clone(),
            host.clone(),
            false,
        ))
    };
    let command_endpoint = endpoint.clone();
    let command_confirm = Arc::clone(&confirm);
    let build = move |legacy: bool| -> Result<(Command, Option<Askpass>), String> {
        let mut command = command_endpoint.transfer_command(
            use_vault,
            legacy,
            kex.as_deref(),
            host_keys.as_deref(),
        );
        let broker = askpass::attach_process(
            &mut command,
            &command_endpoint.username,
            &command_endpoint.host,
            password.clone(),
            Arc::clone(&command_confirm),
            prompt_answer.clone(),
        )?;
        Ok((command, Some(broker)))
    };
    let mut connection = open_connection(build, &host).map_err(|err| {
        diagnostics::warn("sftp", format!("{host}: {err}"));
        err
    })?;
    let home = connection.realpath(".").map_err(|err| {
        let message = format!("Could not read the remote home directory: {err}");
        diagnostics::warn("sftp", format!("{host}: {message}"));
        message
    })?;
    let id = Uuid::new_v4();
    let template = ConnectionTemplate {
        endpoint: endpoint.clone(),
        use_vault,
        kex: template_kex,
        host_keys: template_host_keys,
        host: host.clone(),
    };
    {
        let mut state = transfers.inner.lock().map_err(|err| err.to_string())?;
        state
            .connections
            .insert(id, SharedConnection::new(connection));
        state.templates.insert(id, template);
    }
    diagnostics::info_message(
        "sftp",
        format!(
            "File transfer connection {} opened to {host}",
            &id.simple().to_string()[..8]
        ),
    );
    Ok(SftpConnection {
        id: id.to_string(),
        home,
    })
}

/// Open an extra SFTP connection that authenticates exactly like the main
/// connection, for one segmented download worker.
fn open_worker_connection(
    transfers: &Transfers,
    app: &tauri::AppHandle,
    connection_id: &Uuid,
) -> Result<SharedConnection, String> {
    let template = transfers
        .connection_template(connection_id)
        .ok_or_else(|| "The file transfer connection was closed.".to_owned())?;
    let ConnectionTemplate {
        endpoint,
        use_vault,
        kex,
        host_keys,
        host,
    } = template;
    let confirm = ssh::host_key_confirmation(app.clone(), host.clone(), "sftp");
    let password = if use_vault {
        let id = endpoint
            .credential_id
            .ok_or("This device no longer has a saved login.")?;
        if endpoint.has_jump_host() {
            return Err("Use a manual connection for a device with a jump host.".into());
        }
        let (_username, password) =
            app.state::<crate::vault::Vault>()
                .resolve(id)
                .map_err(|err| {
                    diagnostics::warn("sftp", format!("Saved login for {}: {err}", endpoint.host));
                    err
                })?;
        password
    } else {
        Zeroizing::new(String::new())
    };
    let prompt_answer: Option<askpass::PromptAnswer> = if use_vault {
        None
    } else {
        Some(auth_prompt_provider(
            app.clone(),
            transfers.clone(),
            host.clone(),
            true,
        ))
    };
    let command_endpoint = endpoint.clone();
    let command_confirm = Arc::clone(&confirm);
    let build = move |legacy: bool| -> Result<(Command, Option<Askpass>), String> {
        let mut command = command_endpoint.transfer_command(
            use_vault,
            legacy,
            kex.as_deref(),
            host_keys.as_deref(),
        );
        let broker = askpass::attach_process(
            &mut command,
            &command_endpoint.username,
            &command_endpoint.host,
            password.clone(),
            Arc::clone(&command_confirm),
            prompt_answer.clone(),
        )?;
        Ok((command, Some(broker)))
    };
    let connection = match open_connection(build, &host) {
        Ok(connection) => connection,
        Err(err) => {
            diagnostics::warn("sftp", format!("{host}: {err}"));
            return Err(err);
        }
    };
    Ok(SharedConnection::new(connection))
}

#[tauri::command]
pub async fn sftp_close(
    state: tauri::State<'_, Transfers>,
    connection_id: String,
) -> Result<(), String> {
    let transfers = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || close_blocking(&transfers, &connection_id))
        .await
        .map_err(|_| "The file transfer connection could not be closed.".to_owned())?
}

fn close_blocking(transfers: &Transfers, connection_id: &str) -> Result<(), String> {
    let id = Uuid::parse_str(connection_id.trim())
        .map_err(|_| "The file transfer connection was closed.".to_owned())?;
    let (connection, edits) = {
        let mut state = transfers.inner.lock().map_err(|err| err.to_string())?;
        let connection = state.connections.remove(&id);
        state.templates.remove(&id);
        let edits: Vec<RemoteEdit> = state
            .edits
            .values()
            .filter(|edit| edit.connection_id == id)
            .cloned()
            .collect();
        state.edits.retain(|_, edit| edit.connection_id != id);
        (connection, edits)
    };
    transfers.clear_prompts();
    if let Some(connection) = connection {
        connection.kill();
        if let Ok(mut connection) = connection.connection.lock() {
            connection.shutdown();
        }
        let short = &id.simple().to_string()[..8];
        diagnostics::info_message("sftp", format!("File transfer connection {short} closed"));
    }
    for edit in edits {
        let _ = fs::remove_dir_all(&edit.temp_dir);
    }
    Ok(())
}

#[tauri::command]
pub async fn sftp_list(
    state: tauri::State<'_, Transfers>,
    connection_id: String,
    path: String,
) -> Result<SftpListing, String> {
    let transfers = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || list_blocking(&transfers, &connection_id, &path))
        .await
        .map_err(|_| "The remote folder could not be read.".to_owned())?
}

fn list_blocking(
    transfers: &Transfers,
    connection_id: &str,
    path: &str,
) -> Result<SftpListing, String> {
    let requested = if path.is_empty() { "." } else { path };
    validate_remote_path(requested)?;
    let connection = transfers.connection(connection_id)?;
    let mut conn = connection.lock().map_err(|err| err.to_string())?;
    let canonical = conn
        .realpath(requested)
        .map_err(|err| format!("Could not open the remote folder: {err}"))?;
    let handle = conn
        .opendir(&canonical)
        .map_err(|err| format!("Could not list {canonical}: {err}"))?;
    let read_result: Result<Vec<SftpEntry>, String> = (|| {
        let mut entries = Vec::new();
        while let Some(page) = conn.readdir_page(&handle)? {
            for entry in page {
                if entry.name == "." || entry.name == ".." {
                    continue;
                }
                entries.push(to_entry(entry));
            }
        }
        Ok(entries)
    })();
    let closed = conn.close_handle(&handle);
    let entries = read_result?;
    closed?;
    Ok(SftpListing {
        path: canonical,
        entries,
    })
}

fn entry_kind(permissions: Option<u32>) -> &'static str {
    match permissions.map(|mode| mode & 0o170000) {
        Some(0o040000) => "directory",
        Some(0o100000) => "file",
        Some(0o120000) => "symlink",
        _ => "other",
    }
}

fn to_entry(entry: NameEntry) -> SftpEntry {
    let kind = entry_kind(entry.attrs.permissions);
    SftpEntry {
        name: entry.name,
        kind: kind.to_owned(),
        size: entry.attrs.size.unwrap_or(0),
        modified: entry.attrs.mtime.map(u64::from),
        permissions: entry.attrs.permissions,
    }
}

// ---------------------------------------------------------------------------
// Folder search
// ---------------------------------------------------------------------------

/// Trim and validate a search query. Returns `None` for an empty query, which
/// callers treat as "do not scan".
fn normalise_search_query(query: &str) -> Result<Option<String>, String> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > MAX_SEARCH_QUERY_CHARS {
        return Err(format!(
            "Use a search of at most {MAX_SEARCH_QUERY_CHARS} characters."
        ));
    }
    if trimmed.chars().any(char::is_control) {
        return Err("The search contains characters that are not allowed.".into());
    }
    Ok(Some(trimmed.to_owned()))
}

/// Case-insensitive substring match on an entry name only. `query_lower` must
/// already be lowercased with `to_lowercase`.
fn name_matches_query(name: &str, query_lower: &str) -> bool {
    name.to_lowercase().contains(query_lower)
}

/// Join a canonical folder path and a child entry name without an extra
/// REALPATH round trip.
fn search_child_path(parent: &str, name: &str) -> String {
    let trimmed = parent.trim_end_matches('/');
    if trimmed.is_empty() {
        format!("/{name}")
    } else {
        format!("{trimmed}/{name}")
    }
}

fn sort_search_hits(hits: &mut [SftpSearchHit]) {
    hits.sort_by(|left, right| {
        left.path
            .to_lowercase()
            .cmp(&right.path.to_lowercase())
            .then_with(|| left.path.cmp(&right.path))
    });
}

#[tauri::command]
pub async fn sftp_search(
    state: tauri::State<'_, Transfers>,
    connection_id: String,
    path: String,
    query: String,
    search_id: String,
) -> Result<SftpSearchResult, String> {
    let transfers = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        search_blocking(&transfers, &connection_id, &path, &query, &search_id)
    })
    .await
    .map_err(|_| "The folder could not be searched.".to_owned())?
}

#[tauri::command]
pub async fn sftp_cancel_search(
    state: tauri::State<'_, Transfers>,
    search_id: String,
) -> Result<(), String> {
    let transfers = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let Ok(id) = Uuid::parse_str(search_id.trim()) else {
            return Ok(());
        };
        let flag = transfers
            .inner
            .lock()
            .map_err(|err| err.to_string())?
            .cancellations
            .get(&id)
            .cloned();
        if let Some(flag) = flag {
            flag.store(true, Ordering::Relaxed);
        }
        Ok(())
    })
    .await
    .map_err(|_| "The search could not be cancelled.".to_owned())?
}

fn search_blocking(
    transfers: &Transfers,
    connection_id: &str,
    path: &str,
    query: &str,
    search_id: &str,
) -> Result<SftpSearchResult, String> {
    let Some(query) = normalise_search_query(query)? else {
        return Ok(SftpSearchResult {
            items: Vec::new(),
            truncated: false,
            cancelled: false,
        });
    };
    validate_remote_path(path)?;
    let (job_id, cancel) = transfers.register_job(search_id)?;
    let _guard = JobGuard {
        transfers,
        id: job_id,
    };
    let connection = transfers.connection(connection_id)?;
    let query_lower = query.to_lowercase();
    let started = Instant::now();
    let mut hits: Vec<SftpSearchHit> = Vec::new();
    let mut folders_scanned = 0usize;
    let mut entries_examined = 0usize;
    let mut truncated = false;
    let mut cancelled = false;

    let outcome = with_connection(&connection, |conn| {
        let canonical = match conn.realpath_with_flags(path, &[&cancel]) {
            Ok(canonical) => canonical,
            Err(_) if cancel.load(Ordering::Relaxed) => {
                cancelled = true;
                return Ok(path.to_owned());
            }
            Err(err) => return Err(format!("Could not search the folder: {err}")),
        };
        let mut stack: Vec<(String, usize)> = vec![(canonical.clone(), 0)];
        while let Some((folder, depth)) = stack.pop() {
            if cancel.load(Ordering::Relaxed) {
                cancelled = true;
                break;
            }
            if started.elapsed() >= SEARCH_TIME_BUDGET {
                truncated = true;
                break;
            }
            if folders_scanned >= MAX_SEARCH_DIRECTORIES {
                truncated = true;
                break;
            }
            let is_root = depth == 0;
            let handle = match conn.opendir_with_flags(&folder, &[&cancel]) {
                Ok(handle) => handle,
                Err(_) if cancel.load(Ordering::Relaxed) => {
                    cancelled = true;
                    break;
                }
                Err(err) => {
                    if is_root {
                        return Err(format!("Could not search the folder: {err}"));
                    }
                    // Subfolder errors are skipped; the scan continues.
                    continue;
                }
            };
            folders_scanned += 1;
            let mut subfolders: Vec<String> = Vec::new();
            let mut stop = false;
            loop {
                match conn.readdir_page_with_flags(&handle, &[&cancel]) {
                    Ok(Some(page)) => {
                        for entry in page {
                            if entries_examined % SEARCH_CANCEL_CHECK == 0
                                && cancel.load(Ordering::Relaxed)
                            {
                                cancelled = true;
                                stop = true;
                                break;
                            }
                            if entries_examined >= MAX_SEARCH_ENTRIES {
                                truncated = true;
                                stop = true;
                                break;
                            }
                            entries_examined += 1;
                            if entries_examined % SEARCH_TIME_CHECK == 0
                                && started.elapsed() >= SEARCH_TIME_BUDGET
                            {
                                truncated = true;
                                stop = true;
                                break;
                            }
                            if entry.name == "." || entry.name == ".." {
                                continue;
                            }
                            let child = search_child_path(&folder, &entry.name);
                            let kind = entry_kind(entry.attrs.permissions);
                            if kind == "directory" {
                                if depth + 1 > MAX_SEARCH_DEPTH {
                                    // Depth-limit skips count as truncated, but
                                    // the rest of the tree is still scanned.
                                    truncated = true;
                                } else {
                                    subfolders.push(child.clone());
                                }
                            }
                            if name_matches_query(&entry.name, &query_lower) {
                                if hits.len() >= MAX_SEARCH_RESULTS {
                                    truncated = true;
                                    stop = true;
                                    break;
                                }
                                hits.push(SftpSearchHit {
                                    path: child,
                                    name: entry.name,
                                    kind: kind.to_owned(),
                                    size: entry.attrs.size.unwrap_or(0),
                                    modified: entry.attrs.mtime.map(u64::from),
                                    permissions: entry.attrs.permissions,
                                });
                            }
                        }
                        if stop {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(_) if cancel.load(Ordering::Relaxed) => {
                        cancelled = true;
                        stop = true;
                        break;
                    }
                    Err(err) => {
                        if is_root {
                            let _ = conn.close_handle_with_flags(&handle, &[&cancel]);
                            return Err(format!("Could not search the folder: {err}"));
                        }
                        // Subfolder read errors are skipped; keep scanning.
                        break;
                    }
                }
            }
            let _ = conn.close_handle_with_flags(&handle, &[&cancel]);
            if stop {
                break;
            }
            for subfolder in subfolders.into_iter().rev() {
                stack.push((subfolder, depth + 1));
            }
        }
        Ok(canonical)
    });
    let canonical = match outcome {
        Ok(canonical) => canonical,
        Err(err) => {
            diagnostics::warn("sftp", format!("Folder search failed: {err}"));
            return Err(err);
        }
    };

    sort_search_hits(&mut hits);
    let preview: String = query.chars().take(SEARCH_QUERY_LOG_CHARS).collect();
    diagnostics::info_message(
        "sftp",
        format!(
            "Folder search in {canonical} for \"{preview}\": {} result(s), {folders_scanned} folder(s) scanned, {entries_examined} entries examined, truncated={truncated}, cancelled={cancelled}",
            hits.len()
        ),
    );
    Ok(SftpSearchResult {
        items: hits,
        truncated,
        cancelled,
    })
}

#[tauri::command]
pub async fn sftp_mkdir(
    state: tauri::State<'_, Transfers>,
    connection_id: String,
    path: String,
) -> Result<(), String> {
    let transfers = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        validate_remote_path(&path)?;
        let connection = transfers.connection(&connection_id)?;
        with_connection(&connection, |conn| conn.mkdir(&path))
            .map_err(|err| format!("Could not create the folder: {err}"))
            .inspect_err(|err| diagnostics::warn("sftp", err))
    })
    .await
    .map_err(|_| "The folder could not be created.".to_owned())?
}

#[tauri::command]
pub async fn sftp_rename(
    state: tauri::State<'_, Transfers>,
    connection_id: String,
    from: String,
    to: String,
) -> Result<(), String> {
    let transfers = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        validate_remote_path(&from)?;
        validate_remote_path(&to)?;
        let connection = transfers.connection(&connection_id)?;
        with_connection(&connection, |conn| conn.rename(&from, &to))
            .map_err(|err| format!("Could not rename the item: {err}"))
            .inspect_err(|err| diagnostics::warn("sftp", err))
    })
    .await
    .map_err(|_| "The item could not be renamed.".to_owned())?
}

#[tauri::command]
pub async fn sftp_remove(
    state: tauri::State<'_, Transfers>,
    connection_id: String,
    path: String,
) -> Result<(), String> {
    let transfers = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        validate_remote_path(&path)?;
        let connection = transfers.connection(&connection_id)?;
        with_connection(&connection, |conn| conn.remove_file(&path))
            .map_err(|err| format!("Could not delete the file: {err}"))
            .inspect_err(|err| diagnostics::warn("sftp", err))
    })
    .await
    .map_err(|_| "The file could not be deleted.".to_owned())?
}

#[tauri::command]
pub async fn sftp_rmdir(
    state: tauri::State<'_, Transfers>,
    connection_id: String,
    path: String,
) -> Result<(), String> {
    let transfers = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        validate_remote_path(&path)?;
        let connection = transfers.connection(&connection_id)?;
        with_connection(&connection, |conn| conn.rmdir(&path))
            .map_err(|err| format!("Could not delete the folder: {err}"))
            .inspect_err(|err| diagnostics::warn("sftp", err))
    })
    .await
    .map_err(|_| "The folder could not be deleted.".to_owned())?
}

// ---------------------------------------------------------------------------
// Transfers
// ---------------------------------------------------------------------------

#[tauri::command]
pub async fn sftp_cancel_transfer(
    state: tauri::State<'_, Transfers>,
    job_id: String,
) -> Result<(), String> {
    let transfers = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let Ok(id) = Uuid::parse_str(job_id.trim()) else {
            return Ok(());
        };
        let flag = transfers
            .inner
            .lock()
            .map_err(|err| err.to_string())?
            .cancellations
            .get(&id)
            .cloned();
        if let Some(flag) = flag {
            flag.store(true, Ordering::Relaxed);
        }
        Ok(())
    })
    .await
    .map_err(|_| "The transfer could not be cancelled.".to_owned())?
}

#[tauri::command]
pub async fn sftp_download(
    app: tauri::AppHandle,
    state: tauri::State<'_, Transfers>,
    connection_id: String,
    remote_path: String,
    local_path: String,
    options: SftpTransferOptions,
    progress: Channel<SftpTransferProgress>,
) -> Result<SftpTransferResult, String> {
    let transfers = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let result = download_blocking(
            &transfers,
            &app,
            &connection_id,
            &remote_path,
            &local_path,
            &options,
            &progress,
        );
        if let Err(err) = &result {
            diagnostics::warn("sftp", format!("Download failed: {err}"));
        }
        result
    })
    .await
    .map_err(|_| "The download did not finish.".to_owned())?
}

fn remote_size(
    connection: &Mutex<Connection>,
    remote_path: &str,
    cancel: &AtomicBool,
) -> Result<u64, String> {
    with_connection(connection, |conn| {
        let attrs = conn
            .stat_attrs_with_flags(remote_path, &[cancel])
            .map_err(|err| format!("Could not read the remote file {remote_path}: {err}"))?;
        match attrs {
            Some(attrs) => attrs
                .size
                .ok_or_else(|| "The remote server did not report the file size.".to_owned()),
            None => Err(format!(
                "Could not open the remote file {remote_path}: No such file or directory"
            )),
        }
    })
}

// ---------------------------------------------------------------------------
// Segmented downloads
// ---------------------------------------------------------------------------

/// Clamp the operator's download-worker setting to the supported 1–8 range.
fn download_worker_limit(requested: Option<u8>) -> usize {
    requested
        .map(|value| (value as usize).clamp(DOWNLOAD_WORKERS_MIN, DOWNLOAD_WORKERS_MAX))
        .unwrap_or(DOWNLOAD_WORKERS_DEFAULT)
}

fn segment_count(total: u64, max_workers: usize) -> usize {
    let workers = max_workers.clamp(DOWNLOAD_WORKERS_MIN, DOWNLOAD_WORKERS_MAX);
    if total < SEGMENT_MIN_BYTES || workers <= 1 {
        1
    } else {
        (total / SEGMENT_UNIT_BYTES).min(workers as u64) as usize
    }
}

/// Split `total` bytes into `count` contiguous ranges whose sizes differ by at
/// most one byte and that cover `0..total` without overlap.
fn segment_ranges(total: u64, count: usize) -> Vec<(u64, u64)> {
    let count = count.max(1);
    let base = total / count as u64;
    let extra = total % count as u64;
    let mut ranges = Vec::with_capacity(count);
    let mut start = 0u64;
    for index in 0..count {
        let len = base + if (index as u64) < extra { 1 } else { 0 };
        ranges.push((start, len));
        start += len;
    }
    ranges
}

fn piece_path(local_path: &str, index: usize) -> PathBuf {
    PathBuf::from(format!("{local_path}.part.{index}"))
}

/// Starting offset inside a piece file for resume: keep a prefix shorter than
/// the segment, accept an already-complete piece as-is, and restart a piece
/// that is longer than its segment.
fn piece_resume_offset(piece_len: u64, seg_len: u64) -> u64 {
    if piece_len > seg_len { 0 } else { piece_len }
}

const SEGMENT_MANIFEST_VERSION: u32 = 1;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct SegmentManifest {
    version: u32,
    remote_path: String,
    total: u64,
    ranges: Vec<(u64, u64)>,
}

fn segment_manifest_path(local_path: &str) -> PathBuf {
    PathBuf::from(format!("{local_path}.part.manifest"))
}

fn read_segment_manifest(path: &Path) -> Option<SegmentManifest> {
    let bytes = fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn write_segment_manifest(path: &Path, manifest: &SegmentManifest) -> Result<(), String> {
    let bytes = serde_json::to_vec(manifest)
        .map_err(|err| format!("Could not record the download layout: {err}"))?;
    let temp = PathBuf::from(format!(
        "{}.tmp-{}",
        path.display(),
        Uuid::new_v4().simple()
    ));
    fs::write(&temp, &bytes)
        .map_err(|err| format!("Could not record the download layout: {err}"))?;
    if path.exists() {
        let _ = fs::remove_file(path);
    }
    if let Err(err) = fs::rename(&temp, path) {
        let _ = fs::remove_file(&temp);
        return Err(format!("Could not record the download layout: {err}"));
    }
    Ok(())
}

fn local_part_prefix(local_path: &str) -> Option<(PathBuf, String)> {
    let path = Path::new(local_path);
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let name = path.file_name()?.to_string_lossy().into_owned();
    Some((parent, format!("{name}.part.")))
}

fn remove_stale_segment_pieces(local_path: &str, keep_below: usize) {
    let Some((directory, prefix)) = local_part_prefix(local_path) else {
        return;
    };
    let Ok(entries) = fs::read_dir(&directory) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(suffix) = name.strip_prefix(&prefix) else {
            continue;
        };
        if suffix.is_empty() || !suffix.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        let Ok(index) = suffix.parse::<usize>() else {
            continue;
        };
        if index >= keep_below {
            let _ = fs::remove_file(entry.path());
        }
    }
}

fn prepare_segment_pieces(
    local_path: &str,
    remote_path: &str,
    total: u64,
    ranges: &[(u64, u64)],
    resume: bool,
) -> Result<(Vec<SegmentPiece>, u64), String> {
    let expected = SegmentManifest {
        version: SEGMENT_MANIFEST_VERSION,
        remote_path: remote_path.to_owned(),
        total,
        ranges: ranges.to_vec(),
    };
    let manifest_path = segment_manifest_path(local_path);
    let resume_valid = resume && read_segment_manifest(&manifest_path).as_ref() == Some(&expected);
    if resume_valid {
        remove_stale_segment_pieces(local_path, ranges.len());
    } else {
        remove_stale_segment_pieces(local_path, 0);
        let _ = fs::remove_file(&manifest_path);
    }
    let mut pieces = Vec::with_capacity(ranges.len());
    let mut offsets = Vec::with_capacity(ranges.len());
    for (index, &(seg_start, seg_len)) in ranges.iter().enumerate() {
        let path = piece_path(local_path, index);
        let start_offset = if resume_valid {
            match fs::metadata(&path) {
                Ok(metadata) if metadata.is_file() => {
                    let len = metadata.len();
                    let start = piece_resume_offset(len, seg_len);
                    if len > seg_len {
                        OpenOptions::new()
                            .create(true)
                            .write(true)
                            .truncate(true)
                            .open(&path)
                            .map_err(|err| {
                                format!("Could not open the partial download segment: {err}")
                            })?;
                    }
                    start
                }
                Ok(_) => {
                    return Err("The partial download segment is not a regular file.".into());
                }
                Err(_) => {
                    OpenOptions::new()
                        .create(true)
                        .write(true)
                        .truncate(true)
                        .open(&path)
                        .map_err(|err| {
                            format!("Could not open the partial download segment: {err}")
                        })?;
                    0
                }
            }
        } else {
            OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&path)
                .map_err(|err| format!("Could not open the download segment: {err}"))?;
            0
        };
        offsets.push(start_offset);
        pieces.push(SegmentPiece {
            index,
            seg_start,
            seg_len,
            start_offset,
            path,
        });
    }
    write_segment_manifest(&manifest_path, &expected)?;
    Ok((pieces, resumed_from(&offsets)))
}

fn resumed_from(offsets: &[u64]) -> u64 {
    offsets.iter().copied().fold(0u64, u64::saturating_add)
}

fn has_legacy_partial(local_path: &str) -> bool {
    fs::metadata(format!("{local_path}.part"))
        .map(|metadata| metadata.len() > 0)
        .unwrap_or(false)
}

#[derive(Clone)]
struct SegmentPiece {
    index: usize,
    seg_start: u64,
    seg_len: u64,
    start_offset: u64,
    path: PathBuf,
}

enum SegmentedOutcome {
    Finished(SftpTransferResult),
    Fallback(String),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WorkerOutcome {
    Done,
    Cancelled,
    Stopped,
}

fn shutdown_workers(workers: &[SharedConnection]) {
    // Kill every child first without waiting for operation locks so workers
    // blocked in a read return promptly, then join their reader threads.
    for worker in workers {
        worker.kill();
    }
    for worker in workers {
        if let Ok(mut connection) = worker.lock() {
            connection.shutdown();
        }
    }
}

fn segment_worker(
    transfers: &Transfers,
    connection_id: &Uuid,
    worker: &SharedConnection,
    remote_path: &str,
    piece: &SegmentPiece,
    total: u64,
    cancel: &AtomicBool,
    abort: &AtomicBool,
    counter: &AtomicU64,
) -> Result<WorkerOutcome, String> {
    let stopped = || {
        if cancel.load(Ordering::Relaxed) || !transfers.connection_alive(connection_id) {
            Some(WorkerOutcome::Cancelled)
        } else if abort.load(Ordering::Relaxed) {
            Some(WorkerOutcome::Stopped)
        } else {
            None
        }
    };
    if let Some(outcome) = stopped() {
        return Ok(outcome);
    }
    let flags = [cancel, abort];
    let handle = match with_connection(worker, |conn| {
        conn.open_read_with_flags(remote_path, &flags)
    }) {
        Ok(Some(handle)) => handle,
        Ok(None) => {
            if let Some(outcome) = stopped() {
                return Ok(outcome);
            }
            return Err(format!(
                "Could not open the remote file {remote_path}: No such file or directory"
            ));
        }
        Err(err) => {
            if let Some(outcome) = stopped() {
                return Ok(outcome);
            }
            return Err(format!(
                "Could not open the remote file {remote_path}: {err}"
            ));
        }
    };
    let seg_end = piece.seg_start + piece.seg_len;
    let mut offset = piece.seg_start + piece.start_offset;
    let result: Result<WorkerOutcome, String> = (|| {
        if offset >= seg_end {
            return Ok(WorkerOutcome::Done);
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .open(&piece.path)
            .map_err(|err| {
                format!(
                    "Could not open the download segment {}: {err}",
                    piece.path.display()
                )
            })?;
        file.seek(SeekFrom::Start(piece.start_offset))
            .map_err(|err| format!("Could not open the download segment: {err}"))?;
        while offset < seg_end {
            if let Some(outcome) = stopped() {
                return Ok(outcome);
            }
            let want = (seg_end - offset).min(CHUNK as u64) as u32;
            let chunk = match with_connection(worker, |conn| {
                conn.read_chunk_with_flags(&handle, offset, want, &flags)
            }) {
                Ok(chunk) => chunk,
                Err(err) => {
                    if let Some(outcome) = stopped() {
                        return Ok(outcome);
                    }
                    return Err(format!(
                        "Download segment {} could not read: {err}",
                        piece.index
                    ));
                }
            };
            let Some(data) = chunk else {
                if let Some(outcome) = stopped() {
                    return Ok(outcome);
                }
                return Err(format!(
                    "The remote file ended before the expected {total} bytes."
                ));
            };
            if offset + data.len() as u64 > seg_end {
                return Err("The remote file changed while it was being downloaded.".into());
            }
            file.write_all(&data)
                .map_err(|err| format!("Could not write the download segment: {err}"))?;
            offset += data.len() as u64;
            counter.fetch_add(data.len() as u64, Ordering::Relaxed);
        }
        file.flush()
            .map_err(|err| format!("Could not finish writing the download segment: {err}"))?;
        Ok(WorkerOutcome::Done)
    })();
    let closed = with_connection(worker, |conn| conn.close_handle_with_flags(&handle, &flags));
    match result {
        Ok(WorkerOutcome::Done) => {
            closed?;
            Ok(WorkerOutcome::Done)
        }
        Ok(outcome) => {
            let _ = closed;
            Ok(outcome)
        }
        Err(err) => {
            if let Some(outcome) = stopped() {
                Ok(outcome)
            } else {
                Err(err)
            }
        }
    }
}

fn assemble_segments(pieces: &[SegmentPiece], part_path: &Path) -> Result<(u64, String), String> {
    let mut out = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(part_path)
        .map_err(|err| format!("Could not open the download file: {err}"))?;
    let mut hasher = Sha256::new();
    let mut assembled = 0u64;
    let mut buffer = vec![0u8; CHUNK];
    for piece in pieces {
        let mut file = File::open(&piece.path).map_err(|err| {
            format!(
                "Could not read the download segment {}: {err}",
                piece.path.display()
            )
        })?;
        loop {
            let read = file.read(&mut buffer).map_err(|err| {
                format!(
                    "Could not read the download segment {}: {err}",
                    piece.path.display()
                )
            })?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
            out.write_all(&buffer[..read])
                .map_err(|err| format!("Could not write the download file: {err}"))?;
            assembled += read as u64;
        }
    }
    out.flush()
        .map_err(|err| format!("Could not finish writing the download file: {err}"))?;
    Ok((assembled, hex_encode(&hasher.finalize())))
}

fn segmented_download(
    transfers: &Transfers,
    app: &tauri::AppHandle,
    connection_id: &Uuid,
    remote_path: &str,
    local_path: &str,
    local: &Path,
    total: u64,
    options: &SftpTransferOptions,
    progress: &Channel<SftpTransferProgress>,
    cancel: &Arc<AtomicBool>,
) -> Result<SegmentedOutcome, String> {
    let count = segment_count(total, download_worker_limit(options.workers));
    let ranges = segment_ranges(total, count);
    // Open the worker connections together so a high-latency link pays roughly
    // one handshake instead of one per worker.
    let opened: Vec<Result<SharedConnection, String>> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..count)
            .map(|_| {
                let worker_app = app.clone();
                scope.spawn(move || open_worker_connection(transfers, &worker_app, connection_id))
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| {
                handle
                    .join()
                    .unwrap_or_else(|_| Err("The download worker could not be started.".into()))
            })
            .collect()
    });
    let mut workers: Vec<SharedConnection> = Vec::with_capacity(count);
    let mut failure: Option<String> = None;
    for result in opened {
        match result {
            Ok(worker) => workers.push(worker),
            Err(err) => {
                if failure.is_none() {
                    failure = Some(err);
                }
            }
        }
    }
    if let Some(err) = failure {
        shutdown_workers(&workers);
        return Ok(SegmentedOutcome::Fallback(err));
    }

    let prepared = prepare_segment_pieces(local_path, remote_path, total, &ranges, options.resume);
    let (pieces, resumed) = match prepared {
        Ok(prepared) => prepared,
        Err(err) => {
            shutdown_workers(&workers);
            return Err(err);
        }
    };
    diagnostics::info_message(
        "sftp",
        format!(
            "Segmented download started: {remote_path} -> {local_path} ({total} bytes, {count} segment(s), {count} worker(s), {resumed} bytes already present)"
        ),
    );

    let counter = Arc::new(AtomicU64::new(0));
    let abort = Arc::new(AtomicBool::new(false));
    let (sender, receiver) = mpsc::channel::<(usize, Result<WorkerOutcome, String>)>();
    let mut handles: Vec<thread::JoinHandle<()>> = Vec::with_capacity(count);
    let mut launch_error: Option<String> = None;
    for piece in pieces.clone() {
        let sender = sender.clone();
        let transfers = transfers.clone();
        let worker = workers[piece.index].clone();
        let remote = remote_path.to_owned();
        let cancel_flag = Arc::clone(cancel);
        let abort_flag = Arc::clone(&abort);
        let counter_flag = Arc::clone(&counter);
        let connection_instance = *connection_id;
        let index = piece.index;
        let spawned = thread::Builder::new()
            .name(format!("sftp-segment-{index}"))
            .spawn(move || {
                let result = segment_worker(
                    &transfers,
                    &connection_instance,
                    &worker,
                    &remote,
                    &piece,
                    total,
                    &cancel_flag,
                    &abort_flag,
                    &counter_flag,
                );
                let _ = sender.send((index, result));
            });
        match spawned {
            Ok(handle) => handles.push(handle),
            Err(err) => {
                abort.store(true, Ordering::Relaxed);
                launch_error = Some(format!("Could not start a download segment: {err}"));
                break;
            }
        }
    }
    drop(sender);
    if let Some(err) = launch_error {
        shutdown_workers(&workers);
        for handle in handles {
            let _ = handle.join();
        }
        return Err(err);
    }

    send_progress(progress, "progress", resumed, total);
    let mut finished = 0usize;
    let mut first_error: Option<String> = None;
    let mut saw_cancelled = false;
    let mut last_emit = Instant::now();
    let mut workers_shutdown = false;
    while finished < count {
        match receiver.recv_timeout(PROGRESS_INTERVAL) {
            Ok((index, result)) => {
                finished += 1;
                match result {
                    Ok(WorkerOutcome::Done) => {}
                    Ok(WorkerOutcome::Cancelled) => saw_cancelled = true,
                    Ok(WorkerOutcome::Stopped) => {}
                    Err(message) => {
                        diagnostics::warn(
                            "sftp",
                            format!("Download segment {index} failed: {message}"),
                        );
                        abort.store(true, Ordering::Relaxed);
                        first_error = Some(message);
                        break;
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                // A cancellation or window close may happen while every worker
                // is blocked in a stalled remote read. Kill them so their
                // requests fail and the joins below cannot hang.
                if !workers_shutdown
                    && (cancel.load(Ordering::Relaxed)
                        || !transfers.connection_alive(connection_id))
                {
                    abort.store(true, Ordering::Relaxed);
                    shutdown_workers(&workers);
                    workers_shutdown = true;
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                if first_error.is_none() {
                    first_error = Some("A download segment stopped unexpectedly.".into());
                    abort.store(true, Ordering::Relaxed);
                }
                break;
            }
        }
        if last_emit.elapsed() >= PROGRESS_INTERVAL {
            send_progress(
                progress,
                "progress",
                resumed + counter.load(Ordering::Relaxed),
                total,
            );
            last_emit = Instant::now();
        }
    }
    // Always shut worker connections down before joining their threads so a
    // failed or cancelled segment cannot block the join in packets.recv().
    if !workers_shutdown {
        abort.store(true, Ordering::Relaxed);
        shutdown_workers(&workers);
    }
    for handle in handles {
        let _ = handle.join();
    }

    let outcome = (|| -> Result<SftpTransferResult, String> {
        let was_cancelled = saw_cancelled
            || cancel.load(Ordering::Relaxed)
            || !transfers.connection_alive(connection_id);
        let transferred = resumed + counter.load(Ordering::Relaxed);
        if was_cancelled {
            diagnostics::info_message(
                "sftp",
                format!("Download cancelled: {local_path} ({transferred} of {total} bytes)"),
            );
            return Ok(SftpTransferResult::cancelled(
                local_path,
                total,
                resumed,
                transferred,
            ));
        }
        if let Some(message) = first_error {
            return Err(message);
        }
        let part_path = PathBuf::from(format!("{local_path}.part"));
        let (assembled, sha256) = assemble_segments(&pieces, &part_path)?;
        if assembled != total {
            let _ = fs::remove_file(&part_path);
            return Err(format!(
                "The downloaded segments assembled to {assembled} bytes instead of {total}."
            ));
        }
        if let Ok(metadata) = fs::metadata(local) {
            if !options.overwrite {
                let size = if metadata.is_file() {
                    metadata.len()
                } else {
                    0
                };
                return Ok(SftpTransferResult::exists(local_path, size));
            }
            fs::remove_file(local)
                .map_err(|err| format!("Could not replace {local_path}: {err}"))?;
        }
        fs::rename(&part_path, local)
            .map_err(|err| format!("Could not save {local_path}: {err}"))?;
        for piece in &pieces {
            if let Err(err) = fs::remove_file(&piece.path)
                && err.kind() != std::io::ErrorKind::NotFound
            {
                diagnostics::warn(
                    "sftp",
                    format!(
                        "Could not remove download segment {}: {err}",
                        piece.path.display()
                    ),
                );
            }
        }
        let _ = fs::remove_file(segment_manifest_path(local_path));
        send_progress(progress, "done", total, total);
        diagnostics::info_message(
            "sftp",
            format!(
                "Download finished: {local_path} ({total} bytes, {count} segment(s), resumed from {resumed} bytes, sha256 {sha256})"
            ),
        );
        Ok(SftpTransferResult::done(local_path, total, sha256, resumed))
    })();
    Ok(SegmentedOutcome::Finished(outcome?))
}

fn download_blocking(
    transfers: &Transfers,
    app: &tauri::AppHandle,
    connection_id: &str,
    remote_path: &str,
    local_path: &str,
    options: &SftpTransferOptions,
    progress: &Channel<SftpTransferProgress>,
) -> Result<SftpTransferResult, String> {
    validate_remote_path(remote_path)?;
    let local = validate_local_path(local_path)?;
    let connection_uuid = Uuid::parse_str(connection_id.trim())
        .map_err(|_| "The file transfer connection was closed.".to_owned())?;
    let connection = transfers.connection(connection_id)?;
    let (job_id, cancel) = transfers.register_job(&options.job_id)?;
    let _guard = JobGuard {
        transfers,
        id: job_id,
    };

    if let Ok(metadata) = fs::metadata(&local) {
        if !options.overwrite {
            let size = if metadata.is_file() {
                metadata.len()
            } else {
                0
            };
            return Ok(SftpTransferResult::exists(local_path, size));
        }
        if metadata.is_dir() {
            return Err("The local destination is a folder.".into());
        }
    }

    let total = match remote_size(&connection, remote_path, &cancel) {
        Ok(total) => total,
        Err(_) if cancel.load(Ordering::Relaxed) => {
            return Ok(SftpTransferResult::cancelled(local_path, 0, 0, 0));
        }
        Err(err) => return Err(err),
    };
    let count = segment_count(total, download_worker_limit(options.workers));
    if count > 1 && !has_legacy_partial(local_path) {
        match segmented_download(
            transfers,
            app,
            &connection_uuid,
            remote_path,
            local_path,
            &local,
            total,
            options,
            progress,
            &cancel,
        )? {
            SegmentedOutcome::Finished(result) => return Ok(result),
            SegmentedOutcome::Fallback(reason) => {
                diagnostics::info_message(
                    "sftp",
                    format!(
                        "Segmented download for {local_path} fell back to a single connection: {reason}"
                    ),
                );
            }
        }
    }

    let handle = match with_connection(&connection, |conn| {
        conn.open_interruptible(remote_path, OPEN_READ, &[&cancel])
    }) {
        Ok(handle) => handle,
        Err(_) if cancel.load(Ordering::Relaxed) => {
            return Ok(SftpTransferResult::cancelled(local_path, total, 0, 0));
        }
        Err(err) => {
            return Err(format!(
                "Could not open the remote file {remote_path}: {err}"
            ));
        }
    };

    let part_path = PathBuf::from(format!("{local_path}.part"));
    let mut start = 0u64;
    let mut part = if options.resume {
        match OpenOptions::new().read(true).write(true).open(&part_path) {
            Ok(file) => {
                let len = file
                    .metadata()
                    .map_err(|err| format!("Could not read the partial download: {err}"))?
                    .len();
                if len > 0 && len <= total {
                    start = len;
                    file
                } else {
                    drop(file);
                    OpenOptions::new()
                        .create(true)
                        .write(true)
                        .truncate(true)
                        .open(&part_path)
                        .map_err(|err| format!("Could not open the download file: {err}"))?
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&part_path)
                .map_err(|err| format!("Could not open the download file: {err}"))?,
            Err(err) => return Err(format!("Could not open the download file: {err}")),
        }
    } else {
        OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&part_path)
            .map_err(|err| format!("Could not open the download file: {err}"))?
    };

    let mut hasher = Sha256::new();
    if start > 0 {
        let mut remaining = start;
        let mut buffer = vec![0u8; CHUNK];
        while remaining > 0 {
            let want = remaining.min(CHUNK as u64) as usize;
            let read = part
                .read(&mut buffer[..want])
                .map_err(|err| format!("Could not read the partial download: {err}"))?;
            if read == 0 {
                let _ = with_connection(&connection, |conn| {
                    conn.close_handle_with_flags(&handle, &[&cancel])
                });
                return Err("The partial download changed while it was being resumed.".into());
            }
            hasher.update(&buffer[..read]);
            remaining -= read as u64;
        }
        part.seek(SeekFrom::Start(start))
            .map_err(|err| format!("Could not open the download file: {err}"))?;
    }

    if cancel.load(Ordering::Relaxed) {
        let _ = with_connection(&connection, |conn| {
            conn.close_handle_with_flags(&handle, &[&cancel])
        });
        drop(part);
        return Ok(SftpTransferResult::cancelled(
            local_path, total, start, start,
        ));
    }
    send_progress(progress, "progress", start, total);

    let mut offset = start;
    let mut last_emit = Instant::now();
    let mut cancelled = false;
    let mut short_read = false;
    while offset < total {
        if cancel.load(Ordering::Relaxed) {
            cancelled = true;
            break;
        }
        let want = (total - offset).min(CHUNK as u64) as u32;
        let chunk = match with_connection(&connection, |conn| {
            conn.read_chunk_with_flags(&handle, offset, want, &[&cancel])
        }) {
            Ok(chunk) => chunk,
            Err(_) if cancel.load(Ordering::Relaxed) => {
                cancelled = true;
                break;
            }
            Err(err) => return Err(err),
        };
        let Some(data) = chunk else {
            short_read = true;
            break;
        };
        if offset + data.len() as u64 > total {
            let _ = with_connection(&connection, |conn| {
                conn.close_handle_with_flags(&handle, &[&cancel])
            });
            return Err("The remote file changed while it was being downloaded.".into());
        }
        part.write_all(&data)
            .map_err(|err| format!("Could not write {local_path}: {err}"))?;
        hasher.update(&data);
        offset += data.len() as u64;
        if last_emit.elapsed() >= PROGRESS_INTERVAL {
            send_progress(progress, "progress", offset, total);
            last_emit = Instant::now();
        }
    }

    if !cancelled && cancel.load(Ordering::Relaxed) {
        cancelled = true;
    }
    if cancelled {
        let _ = part.flush();
        drop(part);
        let _ = with_connection(&connection, |conn| {
            conn.close_handle_with_flags(&handle, &[&cancel])
        });
        diagnostics::info_message(
            "sftp",
            format!("Download cancelled: {local_path} ({offset} of {total} bytes)"),
        );
        return Ok(SftpTransferResult::cancelled(
            local_path, total, start, offset,
        ));
    }
    if short_read && offset < total {
        let _ = with_connection(&connection, |conn| conn.close_handle(&handle));
        return Err(format!(
            "The remote file ended before the expected {total} bytes."
        ));
    }

    part.flush()
        .map_err(|err| format!("Could not finish writing {local_path}: {err}"))?;
    drop(part);
    with_connection(&connection, |conn| conn.close_handle(&handle))?;

    if let Ok(metadata) = fs::metadata(&local) {
        if !options.overwrite {
            return Ok(SftpTransferResult::exists(local_path, metadata.len()));
        }
        fs::remove_file(&local).map_err(|err| format!("Could not replace {local_path}: {err}"))?;
    }
    fs::rename(&part_path, &local).map_err(|err| format!("Could not save {local_path}: {err}"))?;

    let sha256 = hex_encode(&hasher.finalize());
    send_progress(progress, "done", total, total);
    diagnostics::info_message(
        "sftp",
        format!("Download finished: {local_path} ({total} bytes)"),
    );
    Ok(SftpTransferResult::done(local_path, total, sha256, start))
}

#[tauri::command]
pub async fn sftp_upload(
    state: tauri::State<'_, Transfers>,
    connection_id: String,
    local_path: String,
    remote_path: String,
    options: SftpTransferOptions,
    progress: Channel<SftpTransferProgress>,
) -> Result<SftpTransferResult, String> {
    let transfers = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let result = upload_blocking(
            &transfers,
            &connection_id,
            &local_path,
            &remote_path,
            &options,
            &progress,
        );
        if let Err(err) = &result {
            diagnostics::warn("sftp", format!("Upload failed: {err}"));
        }
        result
    })
    .await
    .map_err(|_| "The upload did not finish.".to_owned())?
}

fn remote_temp_path(remote_path: &str) -> String {
    format!("{remote_path}.sgrz-upload-{}", Uuid::new_v4().simple())
}

fn remote_backup_path(remote_path: &str) -> String {
    format!("{remote_path}.sgrz-backup-{}", Uuid::new_v4().simple())
}

trait RemoteFileOps {
    fn open_write(&mut self, path: &str, truncate: bool) -> Result<Vec<u8>, String>;
    fn write_chunk(&mut self, handle: &[u8], offset: u64, data: &[u8]) -> Result<(), String>;
    fn close_handle(&mut self, handle: &[u8]) -> Result<(), String>;
    fn rename(&mut self, from: &str, to: &str) -> Result<(), String>;
    fn remove_file(&mut self, path: &str) -> Result<(), String>;
    /// None when the path does not exist; otherwise the entry kind from the
    /// SFTP attributes: "file", "directory", "symlink" or "other".
    fn stat_kind(&mut self, path: &str) -> Result<Option<&'static str>, String>;
    fn replace_file(&mut self, temp: &str, dest: &str) -> Result<(), String> {
        replace_remote_file_ops(self, temp, dest)
    }
}

impl RemoteFileOps for Connection {
    fn open_write(&mut self, path: &str, truncate: bool) -> Result<Vec<u8>, String> {
        let mut flags = OPEN_WRITE | OPEN_CREAT;
        if truncate {
            flags |= OPEN_TRUNC;
        }
        self.open(path, flags)
    }

    fn write_chunk(&mut self, handle: &[u8], offset: u64, data: &[u8]) -> Result<(), String> {
        Connection::write_chunk(self, handle, offset, data)
    }

    fn close_handle(&mut self, handle: &[u8]) -> Result<(), String> {
        Connection::close_handle(self, handle)
    }

    fn rename(&mut self, from: &str, to: &str) -> Result<(), String> {
        Connection::rename(self, from, to)
    }

    fn remove_file(&mut self, path: &str) -> Result<(), String> {
        Connection::remove_file(self, path)
    }

    fn stat_kind(&mut self, path: &str) -> Result<Option<&'static str>, String> {
        self.stat_attrs(path)
            .map(|attrs| attrs.map(|attrs| entry_kind(attrs.permissions)))
    }
}

struct ConnectionFileOps<'a> {
    connection: &'a Mutex<Connection>,
    cancel: Option<&'a AtomicBool>,
}

impl RemoteFileOps for ConnectionFileOps<'_> {
    fn open_write(&mut self, path: &str, truncate: bool) -> Result<Vec<u8>, String> {
        let mut flags = OPEN_WRITE | OPEN_CREAT;
        if truncate {
            flags |= OPEN_TRUNC;
        }
        match self.cancel {
            Some(cancel) => with_connection(self.connection, |conn| {
                conn.open_interruptible(path, flags, &[cancel])
            }),
            None => with_connection(self.connection, |conn| conn.open(path, flags)),
        }
    }

    fn write_chunk(&mut self, handle: &[u8], offset: u64, data: &[u8]) -> Result<(), String> {
        match self.cancel {
            Some(cancel) => with_connection(self.connection, |conn| {
                conn.write_chunk_with_flags(handle, offset, data, &[cancel])
            }),
            None => with_connection(self.connection, |conn| {
                conn.write_chunk(handle, offset, data)
            }),
        }
    }

    fn close_handle(&mut self, handle: &[u8]) -> Result<(), String> {
        match self.cancel {
            Some(cancel) => with_connection(self.connection, |conn| {
                conn.close_handle_with_flags(handle, &[cancel])
            }),
            None => with_connection(self.connection, |conn| conn.close_handle(handle)),
        }
    }

    fn rename(&mut self, from: &str, to: &str) -> Result<(), String> {
        with_connection(self.connection, |conn| conn.rename(from, to))
    }

    fn remove_file(&mut self, path: &str) -> Result<(), String> {
        if self
            .cancel
            .map(|flag| flag.load(Ordering::Relaxed))
            .unwrap_or(false)
        {
            return Ok(());
        }
        with_connection(self.connection, |conn| conn.remove_file(path))
    }

    fn stat_kind(&mut self, path: &str) -> Result<Option<&'static str>, String> {
        with_connection(self.connection, |conn| {
            conn.stat_attrs(path)
                .map(|attrs| attrs.map(|attrs| entry_kind(attrs.permissions)))
        })
    }

    fn replace_file(&mut self, temp: &str, dest: &str) -> Result<(), String> {
        with_connection(self.connection, |conn| {
            replace_remote_file_ops(conn, temp, dest)
        })
    }
}

fn replace_remote_file_ops<R: RemoteFileOps + ?Sized>(
    ops: &mut R,
    temp: &str,
    dest: &str,
) -> Result<(), String> {
    match ops.rename(temp, dest) {
        Ok(()) => Ok(()),
        Err(first_error) => {
            let kind = match ops.stat_kind(dest) {
                Ok(kind) => kind,
                Err(err) => {
                    return Err(format!(
                        "Could not replace the remote file: {first_error} ({err})"
                    ));
                }
            };
            let Some(kind) = kind else {
                return Err(format!("Could not replace the remote file: {first_error}"));
            };
            // Never move a directory (or any other non-regular entry) aside:
            // the uploaded file would replace it while its contents are
            // stranded under a backup name.
            if kind != "file" {
                return Err(format!(
                    "Could not replace the remote file: the destination is not a regular file ({kind})."
                ));
            }
            // SFTP v3 rename may refuse to overwrite. Move the old file aside
            // so the new one can take its place, and restore it if that fails.
            let backup = remote_backup_path(dest);
            if let Err(err) = ops.rename(dest, &backup) {
                return Err(format!(
                    "Could not replace the remote file: {first_error} ({err})"
                ));
            }
            match ops.rename(temp, dest) {
                Ok(()) => {
                    let _ = ops.remove_file(&backup);
                    Ok(())
                }
                Err(err) => match ops.rename(&backup, dest) {
                    Ok(()) => Err(format!("Could not replace the remote file: {err}")),
                    Err(restore_err) => Err(format!(
                        "Could not replace the remote file: {err}; the original could not be restored: {restore_err}"
                    )),
                },
            }
        }
    }
}

#[derive(Debug)]
enum TempUploadOutcome {
    Completed { size: u64, sha256: String },
    Cancelled { transferred: u64 },
}

/// Upload a local file to a unique remote temporary path, then replace the
/// destination only after the upload closes successfully.
fn upload_via_temp<R: RemoteFileOps + ?Sized>(
    ops: &mut R,
    dest: &str,
    mut source: File,
    expected_total: Option<u64>,
    cancel: Option<&AtomicBool>,
    mut on_chunk: impl FnMut(&[u8], u64) -> Result<(), String>,
) -> Result<TempUploadOutcome, String> {
    let is_cancelled = |cancel: Option<&AtomicBool>| {
        cancel
            .map(|flag| flag.load(Ordering::Relaxed))
            .unwrap_or(false)
    };
    if is_cancelled(cancel) {
        return Ok(TempUploadOutcome::Cancelled { transferred: 0 });
    }
    let temp = remote_temp_path(dest);
    let handle = ops
        .open_write(&temp, true)
        .map_err(|err| format!("Could not write the remote file: {err}"))?;
    let mut hasher = Sha256::new();
    let mut offset = 0u64;
    let mut cancelled = false;
    let upload_result: Result<(), String> = (|| {
        let mut buffer = vec![0u8; CHUNK];
        loop {
            if is_cancelled(cancel) {
                cancelled = true;
                break;
            }
            let read = source
                .read(&mut buffer)
                .map_err(|err| format!("Could not read the local file: {err}"))?;
            if read == 0 {
                break;
            }
            if let Some(total) = expected_total
                && offset + read as u64 > total
            {
                return Err("The local file changed while it was being uploaded.".into());
            }
            ops.write_chunk(&handle, offset, &buffer[..read])?;
            on_chunk(&buffer[..read], offset)?;
            hasher.update(&buffer[..read]);
            offset += read as u64;
        }
        Ok(())
    })();
    let closed = ops.close_handle(&handle);
    if let Err(err) = upload_result {
        let _ = closed;
        if is_cancelled(cancel) {
            // A cancelled request may be stuck on a stalled server; avoid
            // another blocking request for cleanup.
            let _ = ops.remove_file(&temp);
            return Ok(TempUploadOutcome::Cancelled {
                transferred: offset,
            });
        }
        let _ = ops.remove_file(&temp);
        return Err(err);
    }
    if let Err(err) = closed {
        if is_cancelled(cancel) {
            return Ok(TempUploadOutcome::Cancelled {
                transferred: offset,
            });
        }
        let _ = ops.remove_file(&temp);
        return Err(err);
    }
    if is_cancelled(cancel) {
        cancelled = true;
    }
    if cancelled {
        let _ = ops.remove_file(&temp);
        return Ok(TempUploadOutcome::Cancelled {
            transferred: offset,
        });
    }
    if let Some(total) = expected_total
        && offset != total
    {
        let _ = ops.remove_file(&temp);
        return Err("The local file changed while it was being uploaded.".into());
    }
    let sha256 = hex_encode(&hasher.finalize());
    if let Err(err) = ops.replace_file(&temp, dest) {
        let _ = ops.remove_file(&temp);
        return Err(err);
    }
    Ok(TempUploadOutcome::Completed {
        size: offset,
        sha256,
    })
}

fn upload_blocking(
    transfers: &Transfers,
    connection_id: &str,
    local_path: &str,
    remote_path: &str,
    options: &SftpTransferOptions,
    progress: &Channel<SftpTransferProgress>,
) -> Result<SftpTransferResult, String> {
    validate_remote_path(remote_path)?;
    let local = validate_local_path(local_path)?;
    let connection = transfers.connection(connection_id)?;
    let (job_id, cancel) = transfers.register_job(&options.job_id)?;
    let _guard = JobGuard {
        transfers,
        id: job_id,
    };

    let metadata =
        fs::metadata(&local).map_err(|err| format!("Could not read the local file: {err}"))?;
    if !metadata.is_file() {
        return Err("The local path is not a regular file.".into());
    }
    let total = metadata.len();

    let remote = match with_connection(&connection, |conn| {
        conn.stat_attrs_with_flags(remote_path, &[&cancel])
            .map_err(|err| format!("Could not check the remote file {remote_path}: {err}"))
    }) {
        Ok(remote) => remote,
        Err(_) if cancel.load(Ordering::Relaxed) => {
            return Ok(SftpTransferResult::cancelled(remote_path, total, 0, 0));
        }
        Err(err) => return Err(err),
    };
    let remote_size = match remote {
        Some(attrs) => Some(
            attrs
                .size
                .ok_or_else(|| "The remote server did not report the file size.".to_owned())?,
        ),
        None => None,
    };

    let (start, use_temp_replace) = match remote_size {
        Some(size) => {
            // Resume continues a partial upload; an explicit overwrite goes
            // through a temporary remote file so the existing copy is never
            // truncated before the new content has been written.
            if options.overwrite {
                (0, true)
            } else if options.resume && size > 0 && size < total {
                (size, false)
            } else {
                return Ok(SftpTransferResult::exists(remote_path, size));
            }
        }
        None => (0, options.overwrite),
    };

    if cancel.load(Ordering::Relaxed) {
        return Ok(SftpTransferResult::cancelled(
            remote_path,
            total,
            start,
            start,
        ));
    }
    let file = File::open(&local).map_err(|err| format!("Could not open the local file: {err}"))?;

    if use_temp_replace {
        send_progress(progress, "progress", 0, total);
        let mut last_emit = Instant::now();
        let mut ops = ConnectionFileOps {
            connection: &connection,
            cancel: Some(&cancel),
        };
        let outcome = upload_via_temp(
            &mut ops,
            remote_path,
            file,
            Some(total),
            Some(&cancel),
            |data, chunk_offset| {
                let already = chunk_offset + data.len() as u64;
                if last_emit.elapsed() >= PROGRESS_INTERVAL {
                    send_progress(progress, "progress", already, total);
                    last_emit = Instant::now();
                }
                Ok(())
            },
        )?;
        return match outcome {
            TempUploadOutcome::Completed { size, sha256 } => {
                if size != total {
                    return Err("The local file changed while it was being uploaded.".into());
                }
                send_progress(progress, "done", total, total);
                diagnostics::info_message(
                    "sftp",
                    format!("Upload finished: {remote_path} ({total} bytes)"),
                );
                Ok(SftpTransferResult::done(remote_path, total, sha256, 0))
            }
            TempUploadOutcome::Cancelled { transferred } => {
                diagnostics::info_message(
                    "sftp",
                    format!("Upload cancelled: {remote_path} ({transferred} of {total} bytes)"),
                );
                Ok(SftpTransferResult::cancelled(
                    remote_path,
                    total,
                    0,
                    transferred,
                ))
            }
        };
    }

    let flags = OPEN_WRITE | OPEN_CREAT;
    let handle = match with_connection(&connection, |conn| {
        conn.open_interruptible(remote_path, flags, &[&cancel])
    }) {
        Ok(handle) => handle,
        Err(_) if cancel.load(Ordering::Relaxed) => {
            return Ok(SftpTransferResult::cancelled(
                remote_path,
                total,
                start,
                start,
            ));
        }
        Err(err) => {
            return Err(format!(
                "Could not open the remote file {remote_path} for writing: {err}"
            ));
        }
    };
    let mut file = file;
    let mut hasher = Sha256::new();
    if start > 0 {
        let mut remaining = start;
        let mut buffer = vec![0u8; CHUNK];
        while remaining > 0 {
            let want = remaining.min(CHUNK as u64) as usize;
            let read = file
                .read(&mut buffer[..want])
                .map_err(|err| format!("Could not read the local file: {err}"))?;
            if read == 0 {
                let _ = with_connection(&connection, |conn| {
                    conn.close_handle_with_flags(&handle, &[&cancel])
                });
                return Err("The local file changed while it was being uploaded.".into());
            }
            hasher.update(&buffer[..read]);
            remaining -= read as u64;
        }
    }

    send_progress(progress, "progress", start, total);
    let mut offset = start;
    let mut last_emit = Instant::now();
    let mut cancelled = false;
    let upload_result: Result<(), String> = (|| {
        let mut buffer = vec![0u8; CHUNK];
        loop {
            if cancel.load(Ordering::Relaxed) {
                cancelled = true;
                break;
            }
            let read = file
                .read(&mut buffer)
                .map_err(|err| format!("Could not read the local file: {err}"))?;
            if read == 0 {
                break;
            }
            if offset + read as u64 > total {
                return Err("The local file changed while it was being uploaded.".into());
            }
            let write = with_connection(&connection, |conn| {
                conn.write_chunk_with_flags(&handle, offset, &buffer[..read], &[&cancel])
            });
            if let Err(err) = write {
                if cancel.load(Ordering::Relaxed) {
                    cancelled = true;
                    break;
                }
                return Err(err);
            }
            hasher.update(&buffer[..read]);
            offset += read as u64;
            if last_emit.elapsed() >= PROGRESS_INTERVAL {
                send_progress(progress, "progress", offset, total);
                last_emit = Instant::now();
            }
        }
        Ok(())
    })();
    let closed = with_connection(&connection, |conn| {
        conn.close_handle_with_flags(&handle, &[&cancel])
    });
    if let Err(err) = upload_result {
        let _ = closed;
        return Err(err);
    }
    if !cancelled && cancel.load(Ordering::Relaxed) {
        cancelled = true;
    }
    if cancelled {
        let _ = closed;
        diagnostics::info_message(
            "sftp",
            format!("Upload cancelled: {remote_path} ({offset} of {total} bytes)"),
        );
        return Ok(SftpTransferResult::cancelled(
            remote_path,
            total,
            start,
            offset,
        ));
    }
    closed?;
    if offset != total {
        return Err("The local file changed while it was being uploaded.".into());
    }

    let sha256 = hex_encode(&hasher.finalize());
    send_progress(progress, "done", total, total);
    diagnostics::info_message(
        "sftp",
        format!("Upload finished: {remote_path} ({total} bytes)"),
    );
    Ok(SftpTransferResult::done(remote_path, total, sha256, start))
}

// ---------------------------------------------------------------------------
// Native dialogs and opener
// ---------------------------------------------------------------------------

#[tauri::command]
pub async fn sftp_pick_upload_files(app: tauri::AppHandle) -> Result<Vec<String>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        use tauri_plugin_dialog::DialogExt;
        let files = app.dialog().file().blocking_pick_files();
        Ok(files
            .map(|files| {
                files
                    .into_iter()
                    .filter_map(|file| file.into_path().ok())
                    .map(|path| path.to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default())
    })
    .await
    .map_err(|_| "Could not open the file picker.".to_owned())?
}

#[tauri::command]
pub async fn sftp_pick_download_folder(app: tauri::AppHandle) -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        use tauri_plugin_dialog::DialogExt;
        Ok(app
            .dialog()
            .file()
            .blocking_pick_folder()
            .and_then(|folder| folder.into_path().ok())
            .map(|path| path.to_string_lossy().into_owned()))
    })
    .await
    .map_err(|_| "Could not open the folder picker.".to_owned())?
}

#[tauri::command]
pub async fn sftp_open_local_file(
    app: tauri::AppHandle,
    state: tauri::State<'_, Transfers>,
    path: String,
) -> Result<(), String> {
    let transfers = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        use tauri_plugin_opener::OpenerExt;
        if path.is_empty() || path.chars().any(char::is_control) {
            return Err("The file path is not valid.".into());
        }
        let canonical = fs::canonicalize(&path)
            .map_err(|_| "The remote edit file is no longer available.".to_owned())?;
        let edit_dirs: Vec<PathBuf> = {
            let state = transfers.inner.lock().map_err(|err| err.to_string())?;
            state
                .edits
                .values()
                .map(|edit| edit.temp_dir.clone())
                .collect()
        };
        let allowed = edit_dirs.iter().any(|dir| {
            fs::canonicalize(dir)
                .map(|canonical_dir| {
                    canonical.starts_with(&canonical_dir) && canonical != canonical_dir
                })
                .unwrap_or(false)
        });
        if !allowed {
            return Err("Only files opened for remote editing can be opened from here.".into());
        }
        app.opener()
            .open_path(canonical.to_string_lossy().into_owned(), None::<&str>)
            .map_err(|err| format!("Could not open the file: {err}"))
    })
    .await
    .map_err(|_| "Could not open the file.".to_owned())?
}

// ---------------------------------------------------------------------------
// Remote edit
// ---------------------------------------------------------------------------

fn lookup_edit(
    transfers: &Transfers,
    edit_id: &str,
) -> Result<(Uuid, RemoteEdit, SharedConnection), String> {
    let edit_uuid = Uuid::parse_str(edit_id.trim())
        .map_err(|_| "The remote edit is no longer open.".to_owned())?;
    let state = transfers.inner.lock().map_err(|err| err.to_string())?;
    let edit = state
        .edits
        .get(&edit_uuid)
        .cloned()
        .ok_or_else(|| "The remote edit is no longer open.".to_owned())?;
    let connection = state
        .connections
        .get(&edit.connection_id)
        .cloned()
        .ok_or_else(|| "The file transfer connection was closed.".to_owned())?;
    Ok((edit_uuid, edit, connection))
}

fn file_sha256(path: &Path) -> Result<Option<(u64, String)>, String> {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("Could not read the local file: {err}")),
    };
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; CHUNK];
    let mut total = 0u64;
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|err| format!("Could not read the local file: {err}"))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        total += read as u64;
    }
    Ok(Some((total, hex_encode(&hasher.finalize()))))
}

fn remote_sha256(
    connection: &Mutex<Connection>,
    remote_path: &str,
) -> Result<Option<(u64, String)>, String> {
    let Some(handle) = with_connection(connection, |conn| conn.open_read(remote_path))
        .map_err(|err| format!("Could not read the remote file {remote_path}: {err}"))?
    else {
        return Ok(None);
    };
    let mut hasher = Sha256::new();
    let mut offset = 0u64;
    let result: Result<(), String> = (|| {
        loop {
            let Some(data) = with_connection(connection, |conn| {
                conn.read_chunk(&handle, offset, CHUNK as u32)
            })?
            else {
                break;
            };
            if data.is_empty() {
                break;
            }
            hasher.update(&data);
            offset += data.len() as u64;
        }
        Ok(())
    })();
    let closed = with_connection(connection, |conn| conn.close_handle(&handle));
    result?;
    closed?;
    Ok(Some((offset, hex_encode(&hasher.finalize()))))
}

#[tauri::command]
pub async fn sftp_start_remote_edit(
    app: tauri::AppHandle,
    state: tauri::State<'_, Transfers>,
    connection_id: String,
    remote_path: String,
) -> Result<RemoteEditSession, String> {
    let transfers = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        start_edit_blocking(&app, &transfers, &connection_id, &remote_path)
    })
    .await
    .map_err(|_| "Could not open the remote file for editing.".to_owned())?
}

fn start_edit_blocking(
    app: &tauri::AppHandle,
    transfers: &Transfers,
    connection_id: &str,
    remote_path: &str,
) -> Result<RemoteEditSession, String> {
    validate_remote_path(remote_path)?;
    let connection_uuid = Uuid::parse_str(connection_id.trim())
        .map_err(|_| "The file transfer connection was closed.".to_owned())?;
    let connection = transfers.connection(connection_id)?;
    let canonical = with_connection(&connection, |conn| {
        conn.realpath(remote_path)
            .map_err(|err| format!("Could not open the remote file {remote_path}: {err}"))
    })?;

    let edit_id = Uuid::new_v4();
    let cache_dir = app
        .path()
        .app_cache_dir()
        .map_err(|err| format!("Could not prepare the edit folder: {err}"))?;
    let temp_dir = cache_dir.join("remote-edits").join(edit_id.to_string());
    let file_name = sanitize_file_name(&canonical);
    let local_path = temp_dir.join(&file_name);
    let original_dir = temp_dir.join("original");
    let original_path = original_dir.join(&file_name);

    let download = || -> Result<(u64, String), String> {
        fs::create_dir_all(&original_dir)
            .map_err(|err| format!("Could not create the edit folder: {err}"))?;
        let mut local_file = File::create(&local_path)
            .map_err(|err| format!("Could not create the local copy: {err}"))?;
        let mut original_file = File::create(&original_path)
            .map_err(|err| format!("Could not create the original copy: {err}"))?;
        let handle = with_connection(&connection, |conn| {
            conn.open(&canonical, OPEN_READ)
                .map_err(|err| format!("Could not open the remote file: {err}"))
        })?;
        let mut hasher = Sha256::new();
        let mut offset = 0u64;
        let read_result: Result<(), String> = (|| {
            loop {
                let Some(data) = with_connection(&connection, |conn| {
                    conn.read_chunk(&handle, offset, CHUNK as u32)
                })?
                else {
                    break;
                };
                if data.is_empty() {
                    break;
                }
                local_file
                    .write_all(&data)
                    .and_then(|_| original_file.write_all(&data))
                    .map_err(|err| format!("Could not write the local copy: {err}"))?;
                hasher.update(&data);
                offset += data.len() as u64;
            }
            Ok(())
        })();
        let closed = with_connection(&connection, |conn| conn.close_handle(&handle));
        local_file
            .flush()
            .map_err(|err| format!("Could not write the local copy: {err}"))?;
        original_file
            .flush()
            .map_err(|err| format!("Could not write the original copy: {err}"))?;
        read_result?;
        closed?;
        Ok((offset, hex_encode(&hasher.finalize())))
    };
    let (size, sha256) = match download() {
        Ok(result) => result,
        Err(err) => {
            let _ = fs::remove_dir_all(&temp_dir);
            return Err(err);
        }
    };

    let edit = RemoteEdit {
        connection_id: connection_uuid,
        remote_path: canonical.clone(),
        local_path: local_path.clone(),
        original_path,
        original_sha256: sha256.clone(),
        temp_dir,
        file_name: file_name.clone(),
    };
    transfers
        .inner
        .lock()
        .map_err(|err| err.to_string())?
        .edits
        .insert(edit_id, edit);
    diagnostics::info_message(
        "sftp",
        format!("Remote edit opened for {canonical} ({size} bytes)"),
    );
    Ok(RemoteEditSession {
        edit_id: edit_id.to_string(),
        remote_path: canonical,
        local_path: local_path.to_string_lossy().into_owned(),
        file_name,
        size,
        sha256,
    })
}

#[tauri::command]
pub async fn sftp_remote_edit_status(
    state: tauri::State<'_, Transfers>,
    edit_id: String,
) -> Result<RemoteEditStatus, String> {
    let transfers = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || edit_status_blocking(&transfers, &edit_id))
        .await
        .map_err(|_| "Could not read the remote edit status.".to_owned())?
}

fn edit_status_blocking(transfers: &Transfers, edit_id: &str) -> Result<RemoteEditStatus, String> {
    let (_, edit, connection) = lookup_edit(transfers, edit_id)?;
    let (local_size, local_sha256, local_changed) = match file_sha256(&edit.local_path)? {
        Some((size, sha)) => {
            let changed = sha != edit.original_sha256;
            (size, sha, changed)
        }
        None => (0, String::new(), true),
    };
    let (remote_size, remote_sha256, remote_changed) =
        match remote_sha256(&connection, &edit.remote_path)? {
            Some((size, sha)) => {
                let changed = sha != edit.original_sha256;
                (Some(size), Some(sha), changed)
            }
            None => (None, None, true),
        };
    Ok(RemoteEditStatus {
        local_changed,
        remote_changed,
        local_size,
        local_sha256,
        remote_size,
        remote_sha256,
    })
}

#[tauri::command]
pub async fn sftp_remote_edit_diff(
    state: tauri::State<'_, Transfers>,
    edit_id: String,
) -> Result<RemoteEditDiff, String> {
    let transfers = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let (_, edit, _) = lookup_edit(&transfers, &edit_id)?;
        let original = fs::read(&edit.original_path)
            .map_err(|err| format!("Could not read the original copy: {err}"))?;
        let local = fs::read(&edit.local_path)
            .map_err(|err| format!("Could not read the local file: {err}"))?;
        Ok(line_diff(&original, &local))
    })
    .await
    .map_err(|_| "Could not build the difference.".to_owned())?
}

#[tauri::command]
pub async fn sftp_save_remote_edit(
    state: tauri::State<'_, Transfers>,
    edit_id: String,
    force: bool,
) -> Result<RemoteEditSaveResult, String> {
    let transfers = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let result = save_edit_blocking(&transfers, &edit_id, force);
        if let Err(err) = &result {
            diagnostics::warn("sftp", format!("Remote edit save failed: {err}"));
        }
        result
    })
    .await
    .map_err(|_| "Could not save the remote file.".to_owned())?
}

fn save_edit_blocking(
    transfers: &Transfers,
    edit_id: &str,
    force: bool,
) -> Result<RemoteEditSaveResult, String> {
    let (edit_uuid, edit, connection) = lookup_edit(transfers, edit_id)?;
    if file_sha256(&edit.local_path)?.is_none() {
        return Err("The local file is no longer available.".into());
    }
    if !force {
        let current = remote_sha256(&connection, &edit.remote_path)?;
        let unchanged = matches!(
            current.as_ref(),
            Some((_, sha)) if *sha == edit.original_sha256
        );
        if !unchanged {
            diagnostics::info_message(
                "sftp",
                format!("Remote edit conflict for {}", edit.remote_path),
            );
            return Ok(RemoteEditSaveResult {
                status: "conflict".into(),
                sha256: String::new(),
                size: 0,
            });
        }
    }

    let next_original = edit.temp_dir.join(format!("{}.new", edit.file_name));
    // Open the local source and snapshot before touching the remote file.
    let file = File::open(&edit.local_path)
        .map_err(|err| format!("Could not read the local file: {err}"))?;
    let mut snapshot = File::create(&next_original)
        .map_err(|err| format!("Could not update the original copy: {err}"))?;
    let mut ops = ConnectionFileOps {
        connection: &connection,
        cancel: None,
    };
    let outcome = upload_via_temp(
        &mut ops,
        &edit.remote_path,
        file,
        None,
        None,
        |data, _offset| {
            snapshot
                .write_all(data)
                .and_then(|_| snapshot.flush())
                .map_err(|err| format!("Could not update the original copy: {err}"))
        },
    );
    let (offset, sha256) = match outcome {
        Ok(TempUploadOutcome::Completed { size, sha256 }) => (size, sha256),
        Ok(TempUploadOutcome::Cancelled { .. }) => {
            let _ = fs::remove_file(&next_original);
            return Err("The remote edit save was cancelled.".into());
        }
        Err(err) => {
            let _ = fs::remove_file(&next_original);
            return Err(err);
        }
    };
    let _ = snapshot.flush();
    drop(snapshot);
    if edit.original_path.exists() {
        fs::remove_file(&edit.original_path)
            .map_err(|err| format!("Could not update the original copy: {err}"))?;
    }
    fs::rename(&next_original, &edit.original_path)
        .map_err(|err| format!("Could not update the original copy: {err}"))?;
    {
        let mut state = transfers.inner.lock().map_err(|err| err.to_string())?;
        if let Some(entry) = state.edits.get_mut(&edit_uuid) {
            entry.original_sha256 = sha256.clone();
        }
    }
    diagnostics::info_message(
        "sftp",
        format!("Remote edit saved to {} ({offset} bytes)", edit.remote_path),
    );
    Ok(RemoteEditSaveResult {
        status: "saved".into(),
        sha256,
        size: offset,
    })
}

#[tauri::command]
pub async fn sftp_discard_remote_edit(
    state: tauri::State<'_, Transfers>,
    edit_id: String,
) -> Result<(), String> {
    let transfers = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let Ok(edit_uuid) = Uuid::parse_str(edit_id.trim()) else {
            return Ok(());
        };
        let edit = transfers
            .inner
            .lock()
            .map_err(|err| err.to_string())?
            .edits
            .remove(&edit_uuid);
        if let Some(edit) = edit {
            let _ = fs::remove_dir_all(&edit.temp_dir);
            diagnostics::info_message(
                "sftp",
                format!("Remote edit discarded for {}", edit.remote_path),
            );
        }
        Ok(())
    })
    .await
    .map_err(|_| "The remote edit could not be discarded.".to_owned())?
}

// ---------------------------------------------------------------------------
// Line diff for remote edit
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum Op {
    Equal(usize, usize),
    Delete(usize),
    Insert(usize),
}

fn fallback_ops(old_len: usize, new_len: usize) -> Vec<Op> {
    let mut ops: Vec<Op> = (0..old_len).map(Op::Delete).collect();
    ops.extend((0..new_len).map(Op::Insert));
    ops
}

struct TraceRow {
    min_k: isize,
    values: Vec<isize>,
}

fn trace_value(row: &TraceRow, k: isize) -> isize {
    let delta = k - row.min_k;
    if delta < 0 || delta % 2 != 0 {
        return 0;
    }
    row.values.get((delta / 2) as usize).copied().unwrap_or(0)
}

fn diff_ops(old: &[&str], new: &[&str]) -> Vec<Op> {
    let n = old.len() as isize;
    let m = new.len() as isize;
    if n == 0 {
        return (0..new.len()).map(Op::Insert).collect();
    }
    if m == 0 {
        return (0..old.len()).map(Op::Delete).collect();
    }
    let max_d = (n + m) as usize;
    let offset = max_d as isize;
    let mut v = vec![0isize; 2 * max_d + 1];
    // Store only the active k range for each step instead of cloning the whole
    // O(n+m) vector; this bounds the trace by O(D^2) and the cell budget below.
    let mut trace: Vec<TraceRow> = Vec::new();
    let mut trace_cells = 0usize;
    let mut found = false;
    for d in 0..=max_d {
        if d > MAX_DIFF_D {
            return fallback_ops(old.len(), new.len());
        }
        let row = if d == 0 {
            TraceRow {
                min_k: 0,
                values: vec![0],
            }
        } else {
            let d_i = d as isize;
            let min_k = -(d_i - 1);
            let mut values = Vec::with_capacity(d);
            for step in 0..d {
                let k = min_k + 2 * step as isize;
                values.push(v[(k + offset) as usize]);
            }
            TraceRow { min_k, values }
        };
        if trace_cells.saturating_add(row.values.len()) > MAX_DIFF_TRACE_CELLS {
            return fallback_ops(old.len(), new.len());
        }
        trace_cells += row.values.len();
        trace.push(row);
        let d_i = d as isize;
        let mut k = -d_i;
        while k <= d_i {
            let idx = (k + offset) as usize;
            let mut x = if k == -d_i
                || (k != d_i && v[(k - 1 + offset) as usize] < v[(k + 1 + offset) as usize])
            {
                v[(k + 1 + offset) as usize]
            } else {
                v[(k - 1 + offset) as usize] + 1
            };
            let mut y = x - k;
            while x < n && y < m && old[x as usize] == new[y as usize] {
                x += 1;
                y += 1;
            }
            v[idx] = x;
            if x >= n && y >= m {
                found = true;
                break;
            }
            k += 2;
        }
        if found {
            break;
        }
    }
    if !found {
        return fallback_ops(old.len(), new.len());
    }

    let mut ops = Vec::new();
    let mut x = n;
    let mut y = m;
    let mut d = trace.len() as isize - 1;
    while d >= 0 {
        let snapshot = &trace[d as usize];
        let k = x - y;
        let prev_k =
            if k == -d || (k != d && trace_value(snapshot, k - 1) < trace_value(snapshot, k + 1)) {
                k + 1
            } else {
                k - 1
            };
        let prev_x = trace_value(snapshot, prev_k);
        let prev_y = prev_x - prev_k;
        while x > prev_x && y > prev_y {
            ops.push(Op::Equal((x - 1) as usize, (y - 1) as usize));
            x -= 1;
            y -= 1;
        }
        if d > 0 {
            if x == prev_x {
                ops.push(Op::Insert((y - 1) as usize));
                y -= 1;
            } else {
                ops.push(Op::Delete((x - 1) as usize));
                x -= 1;
            }
        }
        d -= 1;
    }
    ops.reverse();
    ops
}

struct DiffLine {
    kind: char,
    text: String,
    old_before: usize,
    new_before: usize,
}

fn line_diff(original: &[u8], local: &[u8]) -> RemoteEditDiff {
    if original.contains(&0) || local.contains(&0) {
        return RemoteEditDiff {
            binary: true,
            lines: Vec::new(),
        };
    }
    let old_text = String::from_utf8_lossy(original);
    let new_text = String::from_utf8_lossy(local);
    let old_lines: Vec<&str> = old_text.lines().collect();
    let new_lines: Vec<&str> = new_text.lines().collect();
    let ops = diff_ops(&old_lines, &new_lines);

    let mut lines: Vec<DiffLine> = Vec::new();
    let mut old_before = 0usize;
    let mut new_before = 0usize;
    for op in &ops {
        match *op {
            Op::Equal(ai, _) => {
                lines.push(DiffLine {
                    kind: ' ',
                    text: old_lines[ai].to_owned(),
                    old_before,
                    new_before,
                });
                old_before += 1;
                new_before += 1;
            }
            Op::Delete(ai) => {
                lines.push(DiffLine {
                    kind: '-',
                    text: old_lines[ai].to_owned(),
                    old_before,
                    new_before,
                });
                old_before += 1;
            }
            Op::Insert(bi) => {
                lines.push(DiffLine {
                    kind: '+',
                    text: new_lines[bi].to_owned(),
                    old_before,
                    new_before,
                });
                new_before += 1;
            }
        }
    }

    let changes: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, line)| line.kind != ' ')
        .map(|(index, _)| index)
        .collect();
    if changes.is_empty() {
        return RemoteEditDiff {
            binary: false,
            lines: Vec::new(),
        };
    }

    let mut hunks: Vec<(usize, usize)> = Vec::new();
    for &index in &changes {
        let start = index.saturating_sub(DIFF_CONTEXT);
        let end = (index + DIFF_CONTEXT).min(lines.len() - 1);
        if let Some(last) = hunks.last_mut()
            && start <= last.1 + 1
        {
            last.1 = last.1.max(end);
            continue;
        }
        hunks.push((start, end));
    }

    let mut out: Vec<String> = Vec::new();
    for (start, end) in hunks {
        let slice = &lines[start..=end];
        let old_count = slice.iter().filter(|line| line.kind != '+').count();
        let new_count = slice.iter().filter(|line| line.kind != '-').count();
        let old_start = if old_count == 0 {
            slice[0].old_before
        } else {
            slice[0].old_before + 1
        };
        let new_start = if new_count == 0 {
            slice[0].new_before
        } else {
            slice[0].new_before + 1
        };
        out.push(format!(
            "@@ -{old_start},{old_count} +{new_start},{new_count} @@"
        ));
        for line in slice {
            out.push(format!("{}{}", line.kind, line.text));
        }
    }
    if out.len() > MAX_DIFF_LINES {
        out.truncate(MAX_DIFF_LINES);
        out.push("... diff truncated ...".into());
    }
    RemoteEditDiff {
        binary: false,
        lines: out,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attrs_bytes(attrs: &Attrs) -> Vec<u8> {
        let mut out = Vec::new();
        let mut flags = 0u32;
        if attrs.size.is_some() {
            flags |= 0x1;
        }
        if attrs.permissions.is_some() {
            flags |= 0x4;
        }
        if attrs.mtime.is_some() {
            flags |= 0x8;
        }
        put_u32(&mut out, flags);
        if let Some(size) = attrs.size {
            put_u64(&mut out, size);
        }
        if let Some(permissions) = attrs.permissions {
            put_u32(&mut out, permissions);
        }
        if let Some(mtime) = attrs.mtime {
            put_u32(&mut out, 1);
            put_u32(&mut out, mtime);
        }
        out
    }

    #[test]
    fn frames_are_length_prefixed_with_type_byte() {
        let mut payload = Vec::new();
        put_str(&mut payload, "sftp");
        let frame = encode_frame(SSH_FXP_INIT, &payload);
        assert_eq!(&frame[..4], &(1 + payload.len() as u32).to_be_bytes());
        assert_eq!(frame[4], SSH_FXP_INIT);
        assert_eq!(&frame[5..9], &4u32.to_be_bytes());
        assert_eq!(&frame[9..], b"sftp");

        let mut init = Vec::new();
        put_u32(&mut init, 3);
        let frame = encode_frame(SSH_FXP_INIT, &init);
        assert_eq!(frame, vec![0, 0, 0, 5, 1, 0, 0, 0, 3]);
    }

    #[test]
    fn parses_name_entries_and_attributes() {
        let mut payload = Vec::new();
        put_u32(&mut payload, 7);
        put_u32(&mut payload, 2);
        put_str(&mut payload, "notes.txt");
        put_str(&mut payload, "-rw-r--r-- 1 user group 42 Jan 1 notes.txt");
        let file_attrs = Attrs {
            size: Some(42),
            permissions: Some(0o100644),
            mtime: Some(1_700_000_000),
        };
        payload.extend(attrs_bytes(&file_attrs));
        put_str(&mut payload, "docs");
        put_str(&mut payload, "drwxr-xr-x 1 user group 4096 Jan 1 docs");
        let dir_attrs = Attrs {
            size: Some(4096),
            permissions: Some(0o040755),
            mtime: None,
        };
        payload.extend(attrs_bytes(&dir_attrs));

        let (id, entries) = parse_name_payload(&payload).unwrap();
        assert_eq!(id, 7);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, "notes.txt");
        assert_eq!(entries[0].attrs, file_attrs);
        assert_eq!(entries[1].name, "docs");
        assert_eq!(entries[1].attrs, dir_attrs);

        let file = to_entry(entries[0].clone());
        assert_eq!(file.kind, "file");
        assert_eq!(file.size, 42);
        assert_eq!(file.modified, Some(1_700_000_000));
        let dir = to_entry(entries[1].clone());
        assert_eq!(dir.kind, "directory");
        let unknown = to_entry(NameEntry {
            name: "odd".into(),
            attrs: Attrs::default(),
        });
        assert_eq!(unknown.kind, "other");
        assert_eq!(unknown.size, 0);
        let link = to_entry(NameEntry {
            name: "link".into(),
            attrs: Attrs {
                size: None,
                permissions: Some(0o120777),
                mtime: None,
            },
        });
        assert_eq!(link.kind, "symlink");
    }

    #[test]
    fn attributes_skip_uid_gid_and_extended_entries() {
        let mut out = Vec::new();
        put_u32(&mut out, 0x1 | 0x2 | 0x4 | 0x8 | 0x10);
        put_u64(&mut out, 1234);
        put_u32(&mut out, 1000);
        put_u32(&mut out, 1000);
        put_u32(&mut out, 0o100640);
        put_u32(&mut out, 111);
        put_u32(&mut out, 222);
        put_u32(&mut out, 2);
        put_str(&mut out, "owner@example.com");
        put_str(&mut out, "alice");
        put_str(&mut out, "acl");
        put_str(&mut out, "opaque");
        let mut cursor = Cursor::new(&out);
        let attrs = parse_attrs(&mut cursor).unwrap();
        assert_eq!(
            attrs,
            Attrs {
                size: Some(1234),
                permissions: Some(0o100640),
                mtime: Some(222),
            }
        );
        assert_eq!(cursor.remaining(), 0);

        let mut truncated = Cursor::new(&out[..10]);
        assert!(parse_attrs(&mut truncated).is_err());
    }

    #[test]
    fn status_codes_map_to_clear_messages() {
        assert_eq!(status_message(2, ""), "No such file or directory");
        assert_eq!(status_message(3, ""), "Permission denied");
        assert_eq!(status_message(4, ""), "Failure");
        assert_eq!(status_message(11, ""), "The remote file already exists");
        assert_eq!(status_message(13, ""), "Directory not empty");

        let mut payload = Vec::new();
        put_u32(&mut payload, 9);
        put_u32(&mut payload, 11);
        put_str(&mut payload, "already there");
        put_str(&mut payload, "en");
        let status = parse_status_payload(&payload).unwrap();
        assert_eq!(status.id, 9);
        assert_eq!(status.code, 11);
        assert_eq!(status.message, "already there");
    }

    #[test]
    fn malformed_replies_are_rejected() {
        assert!(Cursor::new(&[0, 0]).u32().is_err());
        let mut short_name = Vec::new();
        put_u32(&mut short_name, 1);
        put_u32(&mut short_name, 1);
        put_str(&mut short_name, "file");
        assert!(parse_name_payload(&short_name).is_err());
    }

    #[test]
    fn path_validation_rejects_control_characters() {
        assert!(validate_remote_path("/srv/files").is_ok());
        assert!(validate_remote_path("/srv/bad\nname").is_err());
        assert!(validate_remote_path("").is_err());

        // A Windows path is only absolute on Windows, so use a native absolute
        // path to exercise the local path checks on every platform.
        let local = if cfg!(windows) {
            "C:\\Users\\me\\Downloads\\file.txt"
        } else {
            "/home/me/Downloads/file.txt"
        };
        assert!(validate_local_path(local).is_ok());
        assert!(validate_local_path("file.txt").is_err());
        let bad = if cfg!(windows) {
            "C:\\Users\\me\\bad\u{7}name.txt"
        } else {
            "/home/me/bad\u{7}name.txt"
        };
        assert!(validate_local_path(bad).is_err());
        assert!(!valid_file_name(".."));
        assert!(!valid_file_name("a/b"));
        assert!(!valid_file_name("a:b"));
        assert!(!valid_file_name("a\\b"));
        assert!(valid_file_name("report-2026.txt"));
    }

    #[test]
    fn sanitises_remote_file_names_for_local_use() {
        assert_eq!(sanitize_file_name("/etc/nginx/nginx.conf"), "nginx.conf");
        assert_eq!(sanitize_file_name("/tmp/a:b*c?.txt"), "a_b_c_.txt");
        assert_eq!(sanitize_file_name("/tmp/dir/"), "dir");
        assert_eq!(sanitize_file_name("/"), "file");
        assert_eq!(sanitize_file_name("/tmp/.."), "file");
        assert_eq!(sanitize_file_name("/tmp/CON"), "_CON");
        assert_eq!(sanitize_file_name("/tmp/COM1.txt"), "_COM1.txt");
        assert_eq!(sanitize_file_name("/tmp/CONSOLE"), "CONSOLE");
        assert!(
            !sanitize_file_name(&format!("/tmp/{}", "a".repeat(300)))
                .chars()
                .count()
                > MAX_EDIT_NAME
        );
    }

    #[test]
    fn identical_files_produce_no_diff_lines() {
        let diff = line_diff(b"a\nb\nc\n", b"a\nb\nc\n");
        assert!(!diff.binary);
        assert!(diff.lines.is_empty());
    }

    #[test]
    fn binary_files_report_no_lines() {
        let diff = line_diff(b"abc\0def", b"abc\0def");
        assert!(diff.binary);
        assert!(diff.lines.is_empty());
        let diff = line_diff(b"plain text", b"has a nul\0byte");
        assert!(diff.binary);
    }

    #[test]
    fn line_diff_produces_unified_hunks() {
        let old = "a\nb\nc\n";
        let new = "a\nx\nc\n";
        let diff = line_diff(old.as_bytes(), new.as_bytes());
        assert!(!diff.binary);
        assert_eq!(
            diff.lines,
            vec![
                "@@ -1,3 +1,3 @@".to_string(),
                " a".to_string(),
                "-b".to_string(),
                "+x".to_string(),
                " c".to_string()
            ]
        );

        let inserted = line_diff(b"a\n", b"x\na\n");
        assert_eq!(
            inserted.lines,
            vec![
                "@@ -1,1 +1,2 @@".to_string(),
                "+x".to_string(),
                " a".to_string()
            ]
        );

        let deleted = line_diff(b"a\nb\n", b"a\n");
        assert_eq!(
            deleted.lines,
            vec![
                "@@ -1,2 +1,1 @@".to_string(),
                " a".to_string(),
                "-b".to_string()
            ]
        );
    }

    #[test]
    fn line_diff_uses_context_and_merges_nearby_changes() {
        let old = (0..12)
            .map(|i| format!("line {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let mut lines: Vec<String> = old.lines().map(str::to_owned).collect();
        lines[9] = "changed 9".into();
        let new = lines.join("\n");
        let diff = line_diff(old.as_bytes(), new.as_bytes());
        assert_eq!(diff.lines[0], "@@ -7,6 +7,6 @@");
        assert!(diff.lines.contains(&"-line 9".to_string()));
        assert!(diff.lines.contains(&"+changed 9".to_string()));
        assert_eq!(diff.lines.last().map(String::as_str), Some(" line 11"));

        let mut lines: Vec<String> = old.lines().map(str::to_owned).collect();
        lines[5] = "changed 5".into();
        let nearby = lines.join("\n");
        let diff = line_diff(old.as_bytes(), nearby.as_bytes());
        assert_eq!(
            diff.lines
                .iter()
                .filter(|line| line.starts_with("@@"))
                .count(),
            1
        );
    }

    #[test]
    fn line_diff_truncates_large_outputs() {
        let old = (0..2500)
            .map(|i| format!("old line {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let new = (0..2500)
            .map(|i| format!("new line {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let diff = line_diff(old.as_bytes(), new.as_bytes());
        assert!(!diff.binary);
        assert_eq!(diff.lines.len(), MAX_DIFF_LINES + 1);
        assert_eq!(
            diff.lines.last().map(String::as_str),
            Some("... diff truncated ...")
        );
    }

    #[test]
    fn transfer_results_serialise_as_camel_case() {
        let value =
            serde_json::to_value(SftpTransferResult::done("/tmp/file", 10, "abc".into(), 4))
                .unwrap();
        assert_eq!(value["status"], "done");
        assert_eq!(value["resumedFrom"], 4);
        assert_eq!(value["transferred"], 10);
        assert_eq!(value["total"], 10);
        assert_eq!(value["sha256"], "abc");

        let cancelled =
            serde_json::to_value(SftpTransferResult::cancelled("/tmp/file", 100, 10, 40)).unwrap();
        assert_eq!(cancelled["status"], "cancelled");
        assert_eq!(cancelled["size"], 100);
        assert_eq!(cancelled["sha256"], "");
        assert_eq!(cancelled["transferred"], 40);

        let exists = serde_json::to_value(SftpTransferResult::exists("/tmp/file", 7)).unwrap();
        assert_eq!(exists["status"], "exists");
        assert_eq!(exists["size"], 7);
        assert_eq!(exists["total"], 0);

        let listing = serde_json::to_value(SftpListing {
            path: "/srv".into(),
            entries: vec![SftpEntry {
                name: "a".into(),
                kind: "file".into(),
                size: 1,
                modified: Some(2),
                permissions: Some(0o100644),
            }],
        })
        .unwrap();
        assert_eq!(listing["path"], "/srv");
        assert_eq!(listing["entries"][0]["name"], "a");
        assert_eq!(listing["entries"][0]["permissions"], 0o100644);

        let progress = serde_json::to_value(SftpTransferProgress {
            event: "progress".into(),
            transferred: 5,
            total: 10,
        })
        .unwrap();
        assert_eq!(progress["transferred"], 5);
        assert_eq!(progress["event"], "progress");

        let options: SftpTransferOptions = serde_json::from_value(serde_json::json!({
            "jobId": "x",
            "resume": true,
            "overwrite": false
        }))
        .unwrap();
        assert_eq!(options.job_id, "x");
        assert!(options.resume);
        assert!(!options.overwrite);
    }

    #[test]
    fn job_ids_must_be_fresh_uuids() {
        let transfers = Transfers::default();
        let id = Uuid::new_v4().to_string();
        let (_, first) = transfers.register_job(&id).unwrap();
        assert!(!first.load(Ordering::Relaxed));
        assert!(
            transfers.register_job(&id).is_err(),
            "a duplicate job id is refused"
        );
        transfers.finish_job(Uuid::parse_str(&id).unwrap());
        assert!(
            transfers.register_job(&id).is_ok(),
            "a finished id can be reused"
        );
        assert!(transfers.register_job("not-a-uuid").is_err());
    }

    #[test]
    fn hex_encoding_is_lowercase() {
        assert_eq!(hex_encode(&[0x00, 0x0f, 0xa5, 0xff]), "000fa5ff");
    }

    #[test]
    fn search_query_validation_trims_and_rejects_bad_input() {
        assert_eq!(normalise_search_query("").unwrap(), None);
        assert_eq!(normalise_search_query("   \t ").unwrap(), None);
        assert_eq!(
            normalise_search_query("  Config  ").unwrap(),
            Some("Config".to_owned())
        );
        let longest = "a".repeat(MAX_SEARCH_QUERY_CHARS);
        assert_eq!(
            normalise_search_query(&longest).unwrap(),
            Some(longest.clone())
        );
        let too_long = "a".repeat(MAX_SEARCH_QUERY_CHARS + 1);
        assert!(normalise_search_query(&too_long).is_err());
        assert!(normalise_search_query("bad\nquery").is_err());
        assert!(normalise_search_query("bad\u{7f}query").is_err());
        assert!(normalise_search_query("tab\there").is_err());
    }

    #[test]
    fn search_matches_names_case_insensitively() {
        assert!(name_matches_query("README.MD", &"readme".to_lowercase()));
        assert!(name_matches_query("Notes.TXT", &"txt".to_lowercase()));
        assert!(name_matches_query("backups", &"BACK".to_lowercase()));
        assert!(!name_matches_query("notes.txt", &"md".to_lowercase()));
        assert!(!name_matches_query("configs", &"cfg".to_lowercase()));
        // The predicate only sees entry names, never a folder path.
        assert!(!name_matches_query(
            "file.txt",
            &"/home/operator/file".to_lowercase()
        ));
    }

    #[test]
    fn search_child_paths_join_for_root_trailing_slash_and_normal_parents() {
        assert_eq!(
            search_child_path("/home/operator/configs", "a.cfg"),
            "/home/operator/configs/a.cfg"
        );
        assert_eq!(search_child_path("/", "etc"), "/etc");
        assert_eq!(search_child_path("/srv/", "logs"), "/srv/logs");
        assert_eq!(search_child_path("/srv///", "logs"), "/srv/logs");
    }

    #[test]
    fn search_hits_sort_by_path_case_insensitively_then_exactly() {
        let hit = |path: &str| SftpSearchHit {
            path: path.into(),
            name: path.rsplit('/').next().unwrap().into(),
            kind: "file".into(),
            size: 0,
            modified: None,
            permissions: None,
        };
        let mut hits = vec![
            hit("/a/b.txt"),
            hit("/a/B.txt"),
            hit("/a/a.txt"),
            hit("/a/C.txt"),
        ];
        sort_search_hits(&mut hits);
        let paths: Vec<&str> = hits.iter().map(|h| h.path.as_str()).collect();
        assert_eq!(paths, vec!["/a/a.txt", "/a/B.txt", "/a/b.txt", "/a/C.txt"]);
    }

    #[test]
    fn search_types_serialise_as_camel_case() {
        let result = SftpSearchResult {
            items: vec![SftpSearchHit {
                path: "/srv/notes.txt".into(),
                name: "notes.txt".into(),
                kind: "file".into(),
                size: 42,
                modified: Some(1_700_000_000),
                permissions: Some(0o100644),
            }],
            truncated: true,
            cancelled: false,
        };
        let value = serde_json::to_value(&result).unwrap();
        assert_eq!(value["truncated"], true);
        assert_eq!(value["cancelled"], false);
        let item = &value["items"][0];
        assert_eq!(item["path"], "/srv/notes.txt");
        assert_eq!(item["name"], "notes.txt");
        assert_eq!(item["kind"], "file");
        assert_eq!(item["size"], 42);
        assert_eq!(item["modified"], 1_700_000_000);
        assert_eq!(item["permissions"], 0o100644);
    }

    #[test]
    fn segment_count_scales_with_large_files_only() {
        assert_eq!(segment_count(0, 4), 1);
        assert_eq!(segment_count(512, 4), 1);
        assert_eq!(segment_count(SEGMENT_MIN_BYTES - 1, 4), 1);
        assert_eq!(segment_count(SEGMENT_MIN_BYTES, 4), 2);
        assert_eq!(segment_count(SEGMENT_MIN_BYTES + SEGMENT_UNIT_BYTES, 4), 3);
        assert_eq!(segment_count(2 * SEGMENT_MIN_BYTES, 4), 4);
        assert_eq!(segment_count(3 * SEGMENT_MIN_BYTES, 4), 4);
        assert_eq!(segment_count(u64::MAX, 4), 4);
    }

    #[test]
    fn download_worker_limit_clamps_and_defaults() {
        assert_eq!(download_worker_limit(None), DOWNLOAD_WORKERS_DEFAULT);
        assert_eq!(download_worker_limit(Some(0)), 1);
        assert_eq!(download_worker_limit(Some(1)), 1);
        assert_eq!(download_worker_limit(Some(4)), 4);
        assert_eq!(download_worker_limit(Some(8)), 8);
        assert_eq!(download_worker_limit(Some(9)), 8);
        assert_eq!(download_worker_limit(Some(255)), 8);
    }

    #[test]
    fn segment_count_respects_requested_workers() {
        let two_mib = 2 * SEGMENT_MIN_BYTES;
        let four_mib = 4 * SEGMENT_MIN_BYTES;
        let sixty_four_mib = 64 * SEGMENT_MIN_BYTES;
        assert_eq!(segment_count(two_mib, 1), 1);
        assert_eq!(segment_count(four_mib, 1), 1);
        assert_eq!(segment_count(four_mib, 2), 2);
        assert_eq!(segment_count(four_mib, 3), 3);
        assert_eq!(segment_count(two_mib, 4), 4);
        assert_eq!(segment_count(four_mib, 4), 4);
        assert_eq!(segment_count(SEGMENT_MIN_BYTES, 8), 2);
        assert_eq!(segment_count(two_mib, 8), 4);
        assert_eq!(segment_count(four_mib, 8), 8);
        assert_eq!(segment_count(64 * SEGMENT_MIN_BYTES, 8), 8);
        assert_eq!(segment_count(64 * SEGMENT_MIN_BYTES, 4), 4);
        assert_eq!(segment_count(sixty_four_mib, 16), 8);
        assert_eq!(segment_count(four_mib, 0), 1);
    }

    #[test]
    fn segment_ranges_cover_total_with_even_sizes() {
        assert_eq!(segment_ranges(4096, 1), vec![(0, 4096)]);
        assert_eq!(segment_ranges(0, 1), vec![(0, 0)]);

        for &(total, count) in &[
            (SEGMENT_MIN_BYTES, 2),
            (2 * SEGMENT_MIN_BYTES, 4),
            (2_000_003, 4),
            (1_500_001, 3),
        ] {
            let ranges = segment_ranges(total, count);
            assert_eq!(ranges.len(), count);
            assert_eq!(ranges[0].0, 0);
            let mut next = 0u64;
            for &(start, len) in &ranges {
                assert_eq!(start, next, "ranges are contiguous");
                assert!(len > 0, "segments are non-empty");
                next += len;
            }
            assert_eq!(next, total, "ranges cover 0..total");
            let min = ranges.iter().map(|&(_, len)| len).min().unwrap();
            let max = ranges.iter().map(|&(_, len)| len).max().unwrap();
            assert!(max - min <= 1, "segment sizes differ by at most one byte");
        }
    }

    #[test]
    fn piece_paths_are_numbered_alongside_the_part_file() {
        assert_eq!(
            piece_path("C:\\Users\\me\\file.bin", 0),
            PathBuf::from("C:\\Users\\me\\file.bin.part.0")
        );
        assert_eq!(
            piece_path("/tmp/file.bin", 3),
            PathBuf::from("/tmp/file.bin.part.3")
        );
    }

    #[test]
    fn prompt_cache_stores_trims_and_clears_answers() {
        let transfers = Transfers::default();
        assert_eq!(transfers.cached_prompt("Password:"), None);
        transfers.remember_prompt("Password: ", "hunter2");
        assert_eq!(
            transfers.cached_prompt("Password:"),
            Some("hunter2".to_owned())
        );
        assert_eq!(
            transfers.cached_prompt("Password:\n"),
            Some("hunter2".to_owned())
        );
        transfers.remember_prompt("Password:", "");
        assert_eq!(
            transfers.cached_prompt("Password:"),
            Some("hunter2".to_owned()),
            "an empty answer never replaces a cached one"
        );
        transfers.remember_prompt("Passphrase:", "secret");
        assert_eq!(
            transfers.cached_prompt("Passphrase:"),
            Some("secret".to_owned())
        );
        transfers.clear_prompts();
        assert_eq!(transfers.cached_prompt("Password:"), None);
        assert_eq!(transfers.cached_prompt("Passphrase:"), None);
    }

    #[test]
    fn resumed_offsets_sum_piece_prefixes() {
        assert_eq!(resumed_from(&[]), 0);
        assert_eq!(resumed_from(&[0, 1024, 512]), 1536);
        assert_eq!(resumed_from(&[u64::MAX, 1]), u64::MAX);
    }

    #[test]
    fn piece_resume_offset_restarts_oversized_pieces() {
        assert_eq!(piece_resume_offset(0, 1024), 0);
        assert_eq!(piece_resume_offset(512, 1024), 512);
        assert_eq!(piece_resume_offset(1024, 1024), 1024);
        assert_eq!(piece_resume_offset(1025, 1024), 0);
    }

    #[test]
    fn connection_alive_is_false_for_unknown_ids() {
        let transfers = Transfers::default();
        assert!(!transfers.connection_alive(&Uuid::new_v4()));
    }

    #[test]
    fn non_utf8_names_are_skipped_without_failing_parse() {
        let mut payload = Vec::new();
        put_u32(&mut payload, 11);
        put_u32(&mut payload, 2);
        let attrs = Attrs {
            size: Some(5),
            permissions: Some(0o100644),
            mtime: None,
        };
        // First entry has a non-UTF-8 name and long_name: skip it, keep parsing.
        put_bytes(&mut payload, b"bad\xffname.txt");
        put_bytes(&mut payload, b"long\xfe");
        payload.extend(attrs_bytes(&attrs));
        // Second entry has a valid name and a non-UTF-8 long_name: parse it.
        put_str(&mut payload, "good.txt");
        put_bytes(&mut payload, b"long\xfd");
        payload.extend(attrs_bytes(&attrs));

        let (id, entries) = parse_name_payload(&payload).unwrap();
        assert_eq!(id, 11);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "good.txt");
        assert_eq!(entries[0].attrs, attrs);
    }

    #[test]
    fn stalled_packet_wait_is_interrupted_by_cancel_flag() {
        let (sender, receiver) = mpsc::channel::<Vec<u8>>();
        let flag = Arc::new(AtomicBool::new(false));
        let setter_flag = Arc::clone(&flag);
        let setter = thread::spawn(move || {
            thread::sleep(Duration::from_millis(30));
            setter_flag.store(true, Ordering::Relaxed);
        });
        let started = Instant::now();
        let result = wait_for_packet(&receiver, &[&flag]);
        assert!(matches!(result, Err(PacketWait::Interrupted)));
        assert!(started.elapsed() < Duration::from_secs(2));
        setter.join().unwrap();
        drop(sender);
    }

    fn sleeping_child() -> Child {
        #[cfg(windows)]
        {
            let mut command = Command::new("ping");
            command.args(["-n", "30", "127.0.0.1"]);
            command
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            command.spawn().expect("spawn sleeping child")
        }
        #[cfg(not(windows))]
        {
            let mut command = Command::new("sleep");
            command.arg("30");
            command
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            command.spawn().expect("spawn sleeping child")
        }
    }

    #[test]
    fn killing_a_connection_does_not_wait_for_its_operation_lock() {
        let mut child = sleeping_child();
        let stdin = child.stdin.take().unwrap();
        let killer = Arc::new(ConnectionKiller {
            child: Mutex::new(child),
        });
        let (_sender, packets) = mpsc::channel();
        let connection = Connection {
            killer: Arc::clone(&killer),
            stdin,
            packets,
            stdout_thread: None,
            stderr_thread: None,
            stderr: Arc::new(Mutex::new(String::new())),
            next_id: 0,
            _askpass: None,
        };
        let shared = SharedConnection::new(connection);
        let guard = shared.lock().unwrap();
        let started = Instant::now();
        shared.kill();
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "kill must not wait for the connection operation lock"
        );
        drop(guard);
    }

    #[test]
    fn segment_resume_is_bound_to_manifest_and_cleans_stale_pieces() {
        let directory = tempfile::tempdir().unwrap();
        let local = directory.path().join("file.bin");
        let local_path = local.to_string_lossy().into_owned();
        let old_ranges = segment_ranges(1000, 2);
        let (pieces, resumed) =
            prepare_segment_pieces(&local_path, "/remote/a.bin", 1000, &old_ranges, false).unwrap();
        assert_eq!(pieces.len(), 2);
        assert_eq!(resumed, 0);
        fs::write(&pieces[0].path, vec![0xAA; 300]).unwrap();
        let leftover = piece_path(&local_path, 9);
        fs::write(&leftover, b"leftover").unwrap();

        // Matching manifest resumes the existing prefix and drops extra pieces.
        let (same, resumed) =
            prepare_segment_pieces(&local_path, "/remote/a.bin", 1000, &old_ranges, true).unwrap();
        assert_eq!(same[0].start_offset, 300);
        assert_eq!(same[1].start_offset, 0);
        assert_eq!(resumed, 300);
        assert!(!leftover.exists());

        // A changed remote size discards the stale partial piece.
        let new_ranges = segment_ranges(1200, 2);
        let (changed, resumed) =
            prepare_segment_pieces(&local_path, "/remote/a.bin", 1200, &new_ranges, true).unwrap();
        assert_eq!(resumed, 0);
        assert_eq!(changed[0].start_offset, 0);
        assert_eq!(fs::metadata(&changed[0].path).unwrap().len(), 0);

        // A changed worker layout with the same total also discards old pieces.
        fs::write(&changed[0].path, vec![0xBB; 100]).unwrap();
        let layout_ranges = segment_ranges(1200, 3);
        let (layout, resumed) =
            prepare_segment_pieces(&local_path, "/remote/a.bin", 1200, &layout_ranges, true)
                .unwrap();
        assert_eq!(layout.len(), 3);
        assert_eq!(resumed, 0);
        assert!(layout.iter().all(|piece| piece.start_offset == 0));
        assert_eq!(fs::metadata(&layout[0].path).unwrap().len(), 0);

        // A changed remote path invalidates the layout even with equal ranges.
        fs::write(&layout[1].path, vec![0xCC; 50]).unwrap();
        let (moved, resumed) =
            prepare_segment_pieces(&local_path, "/remote/b.bin", 1200, &layout_ranges, true)
                .unwrap();
        assert_eq!(resumed, 0);
        assert_eq!(moved[1].start_offset, 0);
    }

    #[test]
    fn large_all_changed_diff_falls_back_without_quadratic_trace() {
        let old: Vec<String> = (0..10_000).map(|index| format!("old {index}")).collect();
        let new: Vec<String> = (0..10_000).map(|index| format!("new {index}")).collect();
        let old_refs: Vec<&str> = old.iter().map(String::as_str).collect();
        let new_refs: Vec<&str> = new.iter().map(String::as_str).collect();
        let ops = diff_ops(&old_refs, &new_refs);
        assert_eq!(ops, fallback_ops(10_000, 10_000));
    }

    #[test]
    fn large_mostly_equal_diff_stays_linear_in_changes() {
        let old: Vec<String> = (0..10_000).map(|index| format!("line {index}")).collect();
        let mut new = old.clone();
        new[5000] = "changed 5000".into();
        let old_refs: Vec<&str> = old.iter().map(String::as_str).collect();
        let new_refs: Vec<&str> = new.iter().map(String::as_str).collect();
        let ops = diff_ops(&old_refs, &new_refs);
        assert_eq!(
            ops.iter()
                .filter(|op| matches!(op, Op::Equal(_, _)))
                .count(),
            9_999
        );
        assert_eq!(
            ops.iter().filter(|op| matches!(op, Op::Delete(_))).count(),
            1
        );
        assert_eq!(
            ops.iter().filter(|op| matches!(op, Op::Insert(_))).count(),
            1
        );
    }

    struct FakeRemote {
        files: HashMap<String, Vec<u8>>,
        dirs: std::collections::HashSet<String>,
        log: Vec<String>,
        refuse_overwrite: bool,
        fail_temp_rename: bool,
        fail_writes_after: Option<usize>,
        writes: usize,
    }

    impl FakeRemote {
        fn new(refuse_overwrite: bool) -> Self {
            Self {
                files: HashMap::new(),
                dirs: std::collections::HashSet::new(),
                log: Vec::new(),
                refuse_overwrite,
                fail_temp_rename: false,
                fail_writes_after: None,
                writes: 0,
            }
        }

        fn with_file(mut self, path: &str, data: &[u8]) -> Self {
            self.files.insert(path.to_owned(), data.to_vec());
            self
        }

        fn with_dir(mut self, path: &str) -> Self {
            self.dirs.insert(path.to_owned());
            self
        }
    }

    impl RemoteFileOps for FakeRemote {
        fn open_write(&mut self, path: &str, truncate: bool) -> Result<Vec<u8>, String> {
            self.log.push(format!("open {path} truncate={truncate}"));
            if truncate || !self.files.contains_key(path) {
                self.files.insert(path.to_owned(), Vec::new());
            }
            Ok(path.as_bytes().to_vec())
        }

        fn write_chunk(&mut self, handle: &[u8], offset: u64, data: &[u8]) -> Result<(), String> {
            let path =
                String::from_utf8(handle.to_vec()).map_err(|_| "invalid handle".to_owned())?;
            self.log.push(format!("write {path}@{offset}"));
            if let Some(limit) = self.fail_writes_after
                && self.writes >= limit
            {
                return Err("simulated write failure".into());
            }
            self.writes += 1;
            let file = self
                .files
                .get_mut(&path)
                .ok_or_else(|| "missing handle".to_owned())?;
            let start = offset as usize;
            let end = start + data.len();
            if file.len() < end {
                file.resize(end, 0);
            }
            file[start..end].copy_from_slice(data);
            Ok(())
        }

        fn close_handle(&mut self, handle: &[u8]) -> Result<(), String> {
            let path =
                String::from_utf8(handle.to_vec()).map_err(|_| "invalid handle".to_owned())?;
            self.log.push(format!("close {path}"));
            Ok(())
        }

        fn rename(&mut self, from: &str, to: &str) -> Result<(), String> {
            self.log.push(format!("rename {from} -> {to}"));
            if self.fail_temp_rename && from.contains(".sgrz-upload-") {
                return Err("simulated rename failure".into());
            }
            if self.refuse_overwrite && (self.files.contains_key(to) || self.dirs.contains(to)) {
                return Err("target exists".into());
            }
            let data = self
                .files
                .remove(from)
                .ok_or_else(|| format!("missing {from}"))?;
            self.files.insert(to.to_owned(), data);
            Ok(())
        }

        fn remove_file(&mut self, path: &str) -> Result<(), String> {
            self.log.push(format!("remove {path}"));
            self.files.remove(path);
            Ok(())
        }

        fn stat_kind(&mut self, path: &str) -> Result<Option<&'static str>, String> {
            self.log.push(format!("stat {path}"));
            if self.dirs.contains(path) {
                Ok(Some("directory"))
            } else if self.files.contains_key(path) {
                Ok(Some("file"))
            } else {
                Ok(None)
            }
        }
    }

    #[test]
    fn remote_replacement_handles_overwrite_and_restores_on_failure() {
        let temp = "/r/file.sgrz-upload-1";

        // Servers whose rename overwrites can replace directly.
        let mut ops = FakeRemote::new(false).with_file("/r/file", b"old");
        ops.files.insert(temp.into(), b"new".to_vec());
        replace_remote_file_ops(&mut ops, temp, "/r/file").unwrap();
        assert_eq!(ops.files.get("/r/file").unwrap(), b"new");
        assert!(!ops.files.contains_key(temp));

        // Servers that refuse overwrite move the original aside and replace it.
        let mut ops = FakeRemote::new(true).with_file("/r/file", b"old");
        ops.files.insert(temp.into(), b"new".to_vec());
        replace_remote_file_ops(&mut ops, temp, "/r/file").unwrap();
        assert_eq!(ops.files.get("/r/file").unwrap(), b"new");
        assert!(!ops.files.contains_key(temp));
        assert!(!ops.files.keys().any(|key| key.contains(".sgrz-backup-")));

        // If the replacement rename still fails, the original is restored.
        let mut ops = FakeRemote::new(true).with_file("/r/file", b"old");
        ops.fail_temp_rename = true;
        ops.files.insert(temp.into(), b"new".to_vec());
        let err = replace_remote_file_ops(&mut ops, temp, "/r/file").unwrap_err();
        assert!(err.contains("Could not replace"));
        assert_eq!(ops.files.get("/r/file").unwrap(), b"old");
        assert_eq!(ops.files.get(temp).unwrap(), b"new");
        assert!(!ops.files.keys().any(|key| key.contains(".sgrz-backup-")));
    }

    #[test]
    fn remote_replacement_refuses_a_directory_destination() {
        let temp = "/r/file.sgrz-upload-1";
        let mut ops = FakeRemote::new(true).with_dir("/r/target");
        ops.files.insert(temp.into(), b"new".to_vec());
        let err = replace_remote_file_ops(&mut ops, temp, "/r/target").unwrap_err();
        assert!(
            err.contains("not a regular file (directory)"),
            "unexpected error: {err}"
        );
        assert!(
            ops.dirs.contains("/r/target"),
            "the destination directory must not be moved aside"
        );
        assert!(!ops.log.iter().any(|line| line.contains(".sgrz-backup-")));
        assert_eq!(ops.files.get(temp).unwrap(), b"new");
    }

    #[test]
    fn temp_upload_preserves_destination_until_success() {
        let directory = tempfile::tempdir().unwrap();
        let local = directory.path().join("local.txt");
        fs::write(&local, b"hello world").unwrap();

        // A failure while streaming (for example snapshot I/O) leaves the
        // destination untouched and removes the remote temporary file.
        let source = File::open(&local).unwrap();
        let mut ops = FakeRemote::new(true).with_file("/r/file", b"old");
        let err = upload_via_temp(&mut ops, "/r/file", source, Some(11), None, |_, _| {
            Err("simulated snapshot failure".into())
        })
        .unwrap_err();
        assert!(err.contains("simulated snapshot failure"));
        assert_eq!(ops.files.get("/r/file").unwrap(), b"old");
        assert!(!ops.files.keys().any(|key| key.contains(".sgrz-upload-")));
        assert!(
            ops.log
                .iter()
                .all(|entry| !entry.starts_with("open /r/file "))
        );

        // A write failure likewise never truncates the destination.
        let source = File::open(&local).unwrap();
        let mut ops = FakeRemote::new(false).with_file("/r/file", b"old");
        ops.fail_writes_after = Some(0);
        let err = upload_via_temp(&mut ops, "/r/file", source, Some(11), None, |_, _| Ok(()))
            .unwrap_err();
        assert!(err.contains("simulated write failure"));
        assert_eq!(ops.files.get("/r/file").unwrap(), b"old");
        assert!(!ops.files.keys().any(|key| key.contains(".sgrz-upload-")));

        // Success writes the temporary file before replacing the destination.
        let source = File::open(&local).unwrap();
        let mut ops = FakeRemote::new(true).with_file("/r/file", b"old");
        let outcome =
            upload_via_temp(&mut ops, "/r/file", source, Some(11), None, |_, _| Ok(())).unwrap();
        match outcome {
            TempUploadOutcome::Completed { size, .. } => assert_eq!(size, 11),
            _ => panic!("expected a completed upload"),
        }
        assert_eq!(ops.files.get("/r/file").unwrap(), b"hello world");
        assert!(
            !ops.files
                .keys()
                .any(|key| key.contains(".sgrz-upload-") || key.contains(".sgrz-backup-"))
        );
        assert!(
            ops.log
                .first()
                .map(|entry| entry.starts_with("open /r/file.sgrz-upload-"))
                .unwrap_or(false)
        );
        assert!(
            ops.log
                .iter()
                .all(|entry| !entry.contains("open /r/file truncate=true"))
        );

        // Cancelling after a chunk removes the temporary file and keeps the old
        // destination intact.
        let cancel = AtomicBool::new(false);
        let source = File::open(&local).unwrap();
        let mut ops = FakeRemote::new(true).with_file("/r/file", b"old");
        let outcome = upload_via_temp(
            &mut ops,
            "/r/file",
            source,
            Some(11),
            Some(&cancel),
            |_, _| {
                cancel.store(true, Ordering::Relaxed);
                Ok(())
            },
        )
        .unwrap();
        match outcome {
            TempUploadOutcome::Cancelled { transferred } => assert_eq!(transferred, 11),
            _ => panic!("expected a cancelled upload"),
        }
        assert_eq!(ops.files.get("/r/file").unwrap(), b"old");
        assert!(!ops.files.keys().any(|key| key.contains(".sgrz-upload-")));
    }
}
