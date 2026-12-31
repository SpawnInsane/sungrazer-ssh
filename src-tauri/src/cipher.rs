//! Reads the negotiated algorithms out of OpenSSH's own debug log.
//!
//! Sungrazer SSH runs the system `ssh`/`sftp` client, so the cipher a session
//! actually uses is decided by OpenSSH, not by the app. The client writes the
//! outcome of the key exchange to its debug log (`-v -E <file>`); this module
//! turns the relevant lines into one small struct for the status bar.
//!
//! This is local debug telemetry for display only, not cryptographic proof of
//! the session's keys. The same PTY carries remote output, so a remote peer
//! could print lookalike `debug1:` lines; never use this data to authenticate a
//! server or treat it as verified key-exchange evidence.

use serde::Serialize;

/// The algorithms one SSH connection settled on.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CipherInfo {
    /// Symmetric cipher protecting what the operator sends.
    pub client_to_server: String,
    /// Symmetric cipher protecting what the device sends back.
    pub server_to_client: String,
    /// Message authentication code for the client-to-server stream.
    pub client_mac: String,
    /// Message authentication code for the server-to-client stream.
    pub server_mac: String,
    /// Key exchange method (for example `curve25519-sha256`).
    pub kex: String,
    /// Host key algorithm OpenSSH verified before authenticating.
    pub host_key: String,
    /// True when the key exchange is a post-quantum hybrid (ML-KEM or
    /// sntrup761 combined with a classical method).
    pub post_quantum: bool,
    /// True when the host key the server proved signs with ML-DSA.
    pub post_quantum_host_key: bool,
    /// True when either direction uses a cipher or MAC that is no longer
    /// considered safe (CBC mode, 3DES, RC4, MD5, SHA-1, or plaintext).
    pub weak: bool,
}

const CLIENT_TO_SERVER: &str = "kex: client->server cipher: ";
const SERVER_TO_CLIENT: &str = "kex: server->client cipher: ";
const MAC_SEPARATOR: &str = " MAC: ";
const COMPRESSION_SEPARATOR: &str = " compression: ";
const KEX_ALGORITHM: &str = "kex: algorithm: ";
const HOST_KEY_ALGORITHM: &str = "kex: host key algorithm: ";
const DEBUG_LINE_PREFIX: &str = "debug1: ";

#[derive(Default)]
struct PendingNegotiation {
    kex: String,
    host_key: String,
    client_to_server: Option<(String, String)>,
    server_to_client: Option<(String, String)>,
}

/// Follows the client's own debug lines across chunks.
///
/// A new `kex: algorithm:` line starts a fresh negotiation, discarding any
/// half-read previous one so an interrupted key exchange cannot combine one
/// direction from the old keys with the other direction from the new keys.
/// Both directions are required before a cipher is reported; identical
/// repeated rekeys report again. The debug log is local-client telemetry for
/// the status display, not cryptographic authentication.
#[derive(Default)]
pub struct CipherTracker {
    pending: PendingNegotiation,
}

impl CipherTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Read one complete debug line. Returns the negotiated algorithms when
    /// this line completes a negotiation.
    pub fn observe_line(&mut self, line: &str) -> Option<CipherInfo> {
        let line = line.trim_end_matches(['\r', '\n']);
        let Some(rest) = line.strip_prefix(DEBUG_LINE_PREFIX) else {
            return None;
        };
        if let Some(kex) = field_after(rest, KEX_ALGORITHM) {
            self.pending = PendingNegotiation {
                kex,
                ..PendingNegotiation::default()
            };
            return None;
        }
        if let Some(host_key) = field_after(rest, HOST_KEY_ALGORITHM) {
            if self.pending.client_to_server.is_some() || self.pending.server_to_client.is_some() {
                self.pending = PendingNegotiation::default();
            }
            self.pending.host_key = host_key;
            return None;
        }
        if let Some((cipher, mac)) = direction(rest, CLIENT_TO_SERVER) {
            self.pending.client_to_server = Some((cipher, mac));
        } else if let Some((cipher, mac)) = direction(rest, SERVER_TO_CLIENT) {
            self.pending.server_to_client = Some((cipher, mac));
        } else {
            return None;
        }
        self.finish()
    }

    fn finish(&mut self) -> Option<CipherInfo> {
        if self.pending.client_to_server.is_none() || self.pending.server_to_client.is_none() {
            return None;
        }
        let pending = std::mem::take(&mut self.pending);
        let (client_to_server, client_mac) = pending.client_to_server?;
        let (server_to_client, server_mac) = pending.server_to_client?;
        let mut info = CipherInfo {
            client_to_server,
            server_to_client,
            client_mac,
            server_mac,
            kex: pending.kex,
            host_key: pending.host_key,
            post_quantum: false,
            post_quantum_host_key: false,
            weak: false,
        };
        info.post_quantum = crate::post_quantum::is_post_quantum_kex(&info.kex);
        info.post_quantum_host_key = crate::post_quantum::is_post_quantum_host_key(&info.host_key);
        info.weak = info.is_weak();
        Some(info)
    }
}

/// Expand an OpenSSH debug log into the algorithms the connection negotiated.
///
/// Both directions must be present: the client logs them only after the key
/// exchange completes, so a half-written or failed connection yields `None`
/// instead of a misleading partial answer. Later completed negotiations win,
/// because a retried connection or rekey appends another key exchange to the
/// same log. An incomplete later negotiation does not overwrite the last
/// completed one.
pub fn parse_debug_cipher(log: &str) -> Option<CipherInfo> {
    parse_debug_rekeys(log).pop()
}

/// Every completed key exchange in an OpenSSH debug log, in order.
pub fn parse_debug_rekeys(log: &str) -> Vec<CipherInfo> {
    let mut tracker = CipherTracker::new();
    log.lines()
        .filter_map(|line| tracker.observe_line(line))
        .collect()
}

/// Returns the cipher and MAC from a direction line.
fn direction(line: &str, prefix: &str) -> Option<(String, String)> {
    let rest = line.strip_prefix(prefix)?;
    let (cipher, after_cipher) = rest.split_once(MAC_SEPARATOR)?;
    let mac = after_cipher
        .split(COMPRESSION_SEPARATOR)
        .next()
        .unwrap_or(after_cipher);
    let cipher = cipher.trim();
    if cipher.is_empty() {
        return None;
    }
    Some((cipher.to_owned(), mac.trim().to_owned()))
}

fn field_after(line: &str, prefix: &str) -> Option<String> {
    let value = line.strip_prefix(prefix)?;
    Some(
        value
            .split(COMPRESSION_SEPARATOR)
            .next()
            .unwrap_or(value)
            .trim()
            .to_owned(),
    )
}

impl CipherInfo {
    fn is_weak(&self) -> bool {
        [&self.client_to_server, &self.server_to_client]
            .iter()
            .any(|cipher| weak_cipher(cipher))
            || [&self.client_mac, &self.server_mac]
                .iter()
                .any(|mac| weak_mac(mac))
    }
}

fn weak_cipher(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    ["cbc", "3des", "arcfour", "des-", "none"]
        .iter()
        .any(|weak| name.contains(weak))
}

fn weak_mac(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    // `<implicit>` marks an AEAD cipher that authenticates on its own, which is
    // stronger than a separate MAC rather than weaker.
    name.contains("md5") || name.contains("sha1") || name == "none"
}

#[cfg(test)]
mod tests {
    use super::*;

    // OpenSSH appends a vendor extension to AEAD cipher names. The suffix is
    // written as an escape so each fixture carries the real wire name.
    const CHACHA: &str = "chacha20-poly1305\u{40}openssh.com";
    const AES_GCM: &str = "aes256-gcm\u{40}openssh.com";
    const HMAC_SHA2: &str = "hmac-sha2-256\u{40}openssh.com";

    /// The key-exchange lines a connected session writes to its debug log.
    fn session_log(server: &str, client: &str, mac: &str) -> String {
        let mut log = String::new();
        log.push_str("debug1: Local version string SSH-2.0-OpenSSH_for_Windows_9.5\r\n");
        log.push_str("debug1: kex: algorithm: mlkem768x25519-sha256\r\n");
        log.push_str("debug1: kex: host key algorithm: ssh-ed25519\r\n");
        log.push_str(&format!(
            "debug1: kex: server->client cipher: {server}{sep}{mac} compression: none\r\n",
            sep = MAC_SEPARATOR
        ));
        log.push_str(&format!(
            "debug1: kex: client->server cipher: {client}{sep}{mac} compression: none\r\n",
            sep = MAC_SEPARATOR
        ));
        log
    }

    #[test]
    fn reads_both_directions_and_the_key_exchange() {
        let info = parse_debug_cipher(&session_log(CHACHA, CHACHA, "<implicit>"))
            .expect("a connected session is readable");
        assert_eq!(info.client_to_server, CHACHA);
        assert_eq!(info.server_to_client, CHACHA);
        assert_eq!(info.client_mac, "<implicit>");
        assert_eq!(info.server_mac, "<implicit>");
        assert_eq!(info.kex, "mlkem768x25519-sha256");
        assert_eq!(info.host_key, "ssh-ed25519");
        assert!(info.post_quantum, "ML-KEM with X25519 is a post-quantum hybrid");
        assert!(!info.post_quantum_host_key);
        assert!(!info.weak);
    }

    #[test]
    fn reports_a_separate_mac() {
        let info = parse_debug_cipher(&session_log(AES_GCM, AES_GCM, HMAC_SHA2)).unwrap();
        assert_eq!(info.server_mac, HMAC_SHA2);
        assert_eq!(info.host_key, "ssh-ed25519");
        assert!(!info.weak, "AES-GCM with HMAC-SHA2 is not legacy");
    }

    #[test]
    fn flags_legacy_ciphers_and_macs() {
        let cbc = session_log("aes256-cbc", "aes256-cbc", "hmac-sha1");
        assert!(parse_debug_cipher(&cbc).unwrap().weak);
        let mixed = session_log("aes256-ctr", "3des-cbc", "hmac-sha2-256");
        assert!(parse_debug_cipher(&mixed).unwrap().weak, "3DES is legacy");
        let md5 = session_log("aes256-ctr", "aes256-ctr", "hmac-md5");
        assert!(
            parse_debug_cipher(&md5).unwrap().weak,
            "an MD5 MAC is legacy"
        );
    }

    #[test]
    fn recognises_a_post_quantum_signature_and_sntrup_hybrid() {
        let log = session_log(CHACHA, CHACHA, "<implicit>")
            .replace("mlkem768x25519-sha256", "sntrup761x25519-sha512")
            .replace("ssh-ed25519", "ssh-mldsa44-ed25519");
        let info = parse_debug_cipher(&log).unwrap();
        assert!(info.post_quantum);
        assert!(info.post_quantum_host_key);
    }

    #[test]
    fn waits_for_the_second_direction() {
        let half = "debug1: kex: client->server cipher: aes256-ctr";
        assert!(parse_debug_cipher(half).is_none());
        assert!(parse_debug_cipher("").is_none());
        assert!(parse_debug_cipher("Connection closed by remote host").is_none());
    }

    #[test]
    fn a_retried_connection_reports_the_last_negotiation() {
        let log = session_log("aes128-ctr", "aes128-ctr", "hmac-sha1")
            + &session_log(CHACHA, CHACHA, "<implicit>");
        let info = parse_debug_cipher(&log).unwrap();
        assert_eq!(info.client_to_server, CHACHA);
        assert!(!info.weak, "only the last negotiation counts");
    }

    #[test]
    fn an_incomplete_rekey_does_not_mix_old_and_new_directions() {
        let log = session_log("aes128-ctr", "aes128-ctr", "hmac-sha1")
            + "debug1: kex: algorithm: curve25519-sha256\r\n\
               debug1: kex: host key algorithm: ssh-ed25519\r\n\
               debug1: kex: server->client cipher: aes256-ctr MAC: hmac-sha2-256 compression: none\r\n";
        let info = parse_debug_cipher(&log).unwrap();
        assert_eq!(info.client_to_server, "aes128-ctr");
        assert_eq!(info.server_to_client, "aes128-ctr");
        assert_eq!(info.kex, "mlkem768x25519-sha256");
        assert_eq!(info.host_key, "ssh-ed25519");
    }

    #[test]
    fn ignores_kex_text_that_is_not_a_client_debug_line() {
        let spoof = "remote banner\r\n\
                     kex: server->client cipher: aes256-ctr MAC: <implicit> compression: none\r\n\
                     kex: client->server cipher: aes256-ctr MAC: <implicit> compression: none\r\n";
        assert!(parse_debug_cipher(spoof).is_none());
    }
}
