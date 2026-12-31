//! Post-quantum key exchange support for the OpenSSH client the app runs.
//!
//! sungrazer-ssh drives the system `ssh`/`sftp` binaries, so whether a session
//! can use post-quantum cryptography is decided by that client. This module
//! asks the client what it supports (`ssh -V` for the version, `ssh -G` for the
//! effective algorithm lists) and turns the answer into the explicit algorithm
//! lists a device policy needs.

use serde::Serialize;
use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// Report the OpenSSH client's version and algorithm support.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SshCapabilities {
    /// Version token after `OpenSSH`, for example `9.5p2` or `10.6p1`.
    pub version: String,
    /// Key exchange methods in the client's effective default order.
    pub kex: Vec<String>,
    /// Host key algorithms in the client's effective default order.
    pub host_key_algorithms: Vec<String>,
    /// The subset of `kex` that is post-quantum (hybrid) key agreement.
    pub post_quantum_kex: Vec<String>,
    /// The subset of `host_key_algorithms` that signs with a post-quantum key.
    pub post_quantum_host_keys: Vec<String>,
}

fn push_unique(list: &mut Vec<String>, value: &str) {
    for entry in list.iter() {
        if entry == value {
            return;
        }
    }
    list.push(value.to_owned());
}

impl SshCapabilities {
    pub fn supports_post_quantum(&self) -> bool {
        !self.post_quantum_kex.is_empty()
    }

    /// The client's strongest post-quantum methods, in its own preference order.
    pub fn post_quantum_only(&self) -> Option<String> {
        if self.supports_post_quantum() {
            Some(self.post_quantum_kex.join(","))
        } else {
            None
        }
    }

    /// Post-quantum methods first, then every classical method the client
    /// offers by default as a fallback. The fallbacks come from the client's
    /// own effective defaults (`ssh -G`), not `ssh -Q kex`, which also lists
    /// legacy groups that OpenSSH keeps out of a default negotiation.
    pub fn preferred(&self) -> Option<String> {
        if !self.supports_post_quantum() {
            return None;
        }
        let mut list: Vec<String> = Vec::new();
        for name in &self.post_quantum_kex {
            push_unique(&mut list, name);
        }
        for name in &self.kex {
            push_unique(&mut list, name);
        }
        Some(list.join(","))
    }
}

static CAPABILITIES: OnceLock<SshCapabilities> = OnceLock::new();

/// Probe the client once per process and reuse the answer.
pub fn capabilities() -> &'static SshCapabilities {
    CAPABILITIES.get_or_init(|| {
        let program = crate::ssh::executable("ssh");
        let capabilities = probe(&program);
        crate::diagnostics::debug(
            "post-quantum",
            format!(
                "probe '{program}': OpenSSH version {}, {} post-quantum kex [{}], {} post-quantum host key(s) [{}]",
                if capabilities.version.is_empty() { "unknown" } else { &capabilities.version },
                capabilities.post_quantum_kex.len(),
                capabilities.post_quantum_kex.join(","),
                capabilities.post_quantum_host_keys.len(),
                capabilities.post_quantum_host_keys.join(","),
            ),
        );
        capabilities
    })
}

/// How long a single probe command (`ssh -V`, `ssh -G`) may run before that
/// candidate is abandoned. A cold antivirus scan of the OpenSSH binary on
/// Windows can take a couple of seconds; a wedged client must not hang the
/// probe forever.
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Run one probe command with piped output and a hard timeout, without
/// opening a console window on Windows.
fn run_probe(program: &str, args: &[&str], timeout: Duration) -> Option<Output> {
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = command.spawn().ok()?;
    let mut stdout = child.stdout.take()?;
    let mut stderr = child.stderr.take()?;
    // Drain both pipes while the child runs: `ssh -G` writes more than the
    // Windows anonymous-pipe buffer, so polling the child without reading
    // would deadlock until the timeout.
    let stdout_reader = std::thread::spawn(move || {
        let mut buffer = Vec::new();
        let _ = stdout.read_to_end(&mut buffer);
        buffer
    });
    let stderr_reader = std::thread::spawn(move || {
        let mut buffer = Vec::new();
        let _ = stderr.read_to_end(&mut buffer);
        buffer
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    let stdout = stdout_reader.join().ok()?;
    let stderr = stderr_reader.join().ok()?;
    Some(Output {
        status,
        stdout,
        stderr,
    })
}

/// Every executable a session could run, in PATH order: absolute paths first,
/// then the bare name as a last resort. Windows resolves a bare executable name
/// through CreateProcess, which reports "access denied" for some installed
/// clients even though the same file runs by path, so each candidate is tried.
/// Candidates are produced lazily, so a slow or dead PATH entry after a working
/// client is never touched.
fn candidates(name: &str) -> Box<dyn Iterator<Item = String>> {
    if name.contains('/') || name.contains('\\') {
        return Box::new(std::iter::once(name.to_owned()));
    }
    let mut file = name.to_owned();
    if cfg!(windows) && std::path::Path::new(name).extension().is_none() {
        file.push_str(".exe");
    }
    let path_file = file.clone();
    let directories: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|paths| std::env::split_paths(&paths).collect())
        .unwrap_or_default();
    let mut seen = std::collections::HashSet::new();
    let from_path = directories
        .into_iter()
        .map(move |directory: PathBuf| directory.join(&path_file))
        .filter(|candidate| candidate.is_file())
        .map(|candidate| candidate.to_string_lossy().into_owned())
        .filter(move |candidate| seen.insert(candidate.clone()));
    Box::new(from_path.chain(std::iter::once(file)))
}

/// Run `ssh -V` / `ssh -G` to learn the client's version and defaults. The
/// first candidate that answers is the client a session will use.
pub fn probe(program: &str) -> SshCapabilities {
    for candidate in candidates(program) {
        if let Some(capabilities) = inspect(&candidate) {
            crate::diagnostics::debug(
                "post-quantum",
                format!("using OpenSSH client {candidate}"),
            );
            return capabilities;
        }
    }
    SshCapabilities::default()
}

fn inspect(program: &str) -> Option<SshCapabilities> {
    let version = version_of(program)?;
    let config = run_probe(program, &["-G", "localhost"], PROBE_TIMEOUT)
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
        .unwrap_or_default();
    let kex = config_list(&config, "kexalgorithms");
    let host_key_algorithms = config_list(&config, "hostkeyalgorithms");
    let post_quantum_kex = kex
        .iter()
        .filter(|name| is_post_quantum_kex(name))
        .cloned()
        .collect();
    let post_quantum_host_keys = host_key_algorithms
        .iter()
        .filter(|name| is_post_quantum_host_key(name))
        .cloned()
        .collect();
    Some(SshCapabilities {
        version,
        kex,
        host_key_algorithms,
        post_quantum_kex,
        post_quantum_host_keys,
    })
}

/// Read the one-line version banner. `ssh -V` writes it to stderr.
fn version_of(program: &str) -> Option<String> {
    let output = run_probe(program, &["-V"], PROBE_TIMEOUT)?;
    let banner = String::from_utf8_lossy(&output.stderr);
    let banner = if banner.trim().is_empty() {
        String::from_utf8_lossy(&output.stdout)
    } else {
        banner
    };
    let version = version_token(&banner);
    if version.is_empty() {
        None
    } else {
        Some(version)
    }
}

/// Extract `9.5p2` from `OpenSSH_for_Windows_9.5p2, LibreSSL 3.8.2`.
fn version_token(banner: &str) -> String {
    banner
        .split_whitespace()
        .find_map(|word| {
            let word = word.trim_matches(|ch: char| !ch.is_ascii_alphanumeric() && ch != '.');
            let candidate = word.rsplit('_').next().unwrap_or(word);
            if candidate.starts_with(|ch: char| ch.is_ascii_digit()) {
                Some(candidate.to_owned())
            } else {
                None
            }
        })
        .unwrap_or_default()
}

/// One effective setting from `ssh -G`, split on commas.
fn config_list(config: &str, key: &str) -> Vec<String> {
    config
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(' ')?;
            if name.trim().eq_ignore_ascii_case(key) {
                Some(
                    value
                        .split(',')
                        .map(str::trim)
                        .filter(|value| !value.is_empty())
                        .map(str::to_owned)
                        .collect(),
                )
            } else {
                None
            }
        })
        .unwrap_or_default()
}

/// Hybrid key agreement that combines a post-quantum KEM with a classical one.
pub fn is_post_quantum_kex(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.contains("mlkem") || name.contains("sntrup")
}

/// Host key algorithms that sign with ML-DSA (FIPS 204), optionally hybridised
/// with Ed25519.
pub fn is_post_quantum_host_key(name: &str) -> bool {
    name.to_ascii_lowercase().contains("mldsa")
}

#[tauri::command]
pub async fn ssh_capabilities() -> SshCapabilities {
    tauri::async_runtime::spawn_blocking(|| capabilities().clone())
        .await
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    const MODERN: &str = "\
host localhost
kexalgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group16-sha512
hostkeyalgorithms ssh-mldsa44-ed25519,ssh-ed25519,rsa-sha2-512
";

    const LEGACY: &str = "\
host localhost
kexalgorithms curve25519-sha256,ecdh-sha2-nistp256
hostkeyalgorithms ssh-ed25519,rsa-sha2-512
";

    /// The local client, when one is installed. Ignored by default because a
    /// headless build host may have no OpenSSH at all.
    #[test]
    #[ignore = "probes the OpenSSH client on this machine"]
    fn reports_the_local_client() {
        let capabilities = probe(&crate::ssh::executable("ssh"));
        println!("{capabilities:#?}");
        assert!(
            !capabilities.version.is_empty(),
            "no OpenSSH client was found"
        );
        assert!(
            !capabilities.kex.is_empty(),
            "the client reported no key exchange methods"
        );
    }

    #[test]
    fn reads_the_version_out_of_the_vendor_banner() {
        assert_eq!(
            version_token("OpenSSH_for_Windows_9.5p2, LibreSSL 3.8.2"),
            "9.5p2"
        );
        assert_eq!(version_token("OpenSSH_10.6p1, OpenSSL 3.5.9"), "10.6p1");
        assert_eq!(version_token("unrecognised"), "");
    }

    #[test]
    fn finds_post_quantum_algorithms_in_the_client_defaults() {
        let kex = config_list(MODERN, "kexalgorithms");
        assert_eq!(kex.len(), 5);
        let pq: Vec<String> = kex
            .iter()
            .filter(|name| is_post_quantum_kex(name))
            .cloned()
            .collect();
        assert_eq!(
            pq,
            vec![
                "mlkem768x25519-sha256".to_string(),
                "sntrup761x25519-sha512".to_string()
            ]
        );
        let host_keys = config_list(MODERN, "hostkeyalgorithms");
        assert!(is_post_quantum_host_key(&host_keys[0]));
    }

    #[test]
    fn preferred_puts_post_quantum_first_and_keeps_classical_fallbacks() {
        let capabilities = SshCapabilities {
            version: "10.6p1".into(),
            kex: config_list(MODERN, "kexalgorithms"),
            host_key_algorithms: config_list(MODERN, "hostkeyalgorithms"),
            post_quantum_kex: vec![
                "mlkem768x25519-sha256".into(),
                "sntrup761x25519-sha512".into(),
            ],
            post_quantum_host_keys: vec!["ssh-mldsa44-ed25519".into()],
        };
        assert!(capabilities.supports_post_quantum());
        assert_eq!(
            capabilities.preferred().unwrap(),
            "mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group16-sha512"
        );
        assert_eq!(
            capabilities.post_quantum_only().unwrap(),
            "mlkem768x25519-sha256,sntrup761x25519-sha512"
        );
    }

    #[test]
    fn a_client_without_post_quantum_offers_no_override() {
        let capabilities = SshCapabilities {
            version: "9.5p2".into(),
            kex: config_list(LEGACY, "kexalgorithms"),
            host_key_algorithms: config_list(LEGACY, "hostkeyalgorithms"),
            post_quantum_kex: Vec::new(),
            post_quantum_host_keys: Vec::new(),
        };
        assert!(!capabilities.supports_post_quantum());
        assert!(capabilities.preferred().is_none());
        assert!(capabilities.post_quantum_only().is_none());
    }

    #[test]
    fn an_explicit_path_is_the_only_candidate() {
        assert_eq!(
            candidates("/opt/ssh").collect::<Vec<_>>(),
            vec!["/opt/ssh".to_string()]
        );
    }

    #[test]
    fn a_missing_program_reports_the_default() {
        assert_eq!(
            probe("/definitely/missing/sungrazer-ssh-probe"),
            SshCapabilities::default()
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_probe_command_that_hangs_is_killed_at_the_timeout() {
        let started = Instant::now();
        assert!(run_probe("sh", &["-c", "sleep 5"], Duration::from_millis(100)).is_none());
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "the probe waited past its timeout"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_probe_command_returns_its_piped_output() {
        let output = run_probe("sh", &["-c", "printf hi"], Duration::from_secs(2))
            .expect("the probe command should run");
        assert!(output.status.success());
        assert_eq!(output.stdout, b"hi");
    }

    #[cfg(unix)]
    #[test]
    fn a_probe_command_writing_more_than_a_pipe_buffer_completes() {
        let output = run_probe(
            "sh",
            &["-c", "head -c 1048576 /dev/zero"],
            Duration::from_secs(5),
        )
        .expect("a command writing more than a pipe buffer should complete");
        assert!(output.status.success());
        assert_eq!(output.stdout.len(), 1_048_576);
    }

    #[test]
    fn recognises_the_wire_names() {
        assert!(is_post_quantum_kex("mlkem768x25519-sha256"));
        assert!(is_post_quantum_kex("mlkem768nistp256-sha256"));
        assert!(is_post_quantum_kex("sntrup761x25519-sha512"));
        assert!(is_post_quantum_kex("sntrup761x25519-sha512@openssh.com"));
        assert!(!is_post_quantum_kex("curve25519-sha256"));
        assert!(is_post_quantum_host_key("ssh-mldsa44-ed25519"));
        assert!(!is_post_quantum_host_key("ssh-ed25519"));
    }
}
