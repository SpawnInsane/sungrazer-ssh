use crate::{
    askpass::{Askpass, HostKeyConfirmation},
    cipher::{CipherInfo, CipherTracker},
    logging::{LogSettings, LogWriter},
    post_quantum::{SshCapabilities, SshPolicy},
    telnet::TelnetCodec,
    vault::Vault,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use portable_pty::{Child, ChildKiller, CommandBuilder, MasterPty, PtySize, native_pty_system};
use serde::{Deserialize, Serialize};
use serial2::{CharSize, FlowControl, Parity, SerialPort, Settings, StopBits};
use std::{
    collections::{HashMap, VecDeque},
    io::{Read, Write},
    net::{Ipv6Addr, Shutdown, SocketAddr, TcpStream, ToSocketAddrs},
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};
use tauri::{Manager, ipc::Channel};
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Clone, Deserialize, Serialize, PartialEq)]
pub struct Endpoint {
    pub(crate) host: String,
    pub(crate) username: String,
    pub(crate) port: Option<u16>,
    #[serde(default)]
    options: SshOptions,
    #[serde(default)]
    terminal: TerminalPreferences,
    #[serde(default)]
    logon: LogonActions,
    #[serde(default)]
    logging: LogSettings,
    #[serde(
        default,
        rename = "credentialId",
        skip_serializing_if = "Option::is_none"
    )]
    pub(crate) credential_id: Option<Uuid>,
}

/// Logon automation: an optional first command plus expect/send steps.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
pub struct LogonActions {
    pub initial_command: String,
    pub send_initial_carriage_return: bool,
    pub expect_send: Vec<ExpectSend>,
    /// Stored automation runs only when the operator has enabled it. Imported
    /// profiles are saved disabled so a file cannot type into a connection
    /// before the operator reviews the actions.
    pub enabled: bool,
}

impl Default for LogonActions {
    fn default() -> Self {
        Self {
            initial_command: String::new(),
            send_initial_carriage_return: false,
            expect_send: Vec::new(),
            enabled: true,
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
pub struct ExpectSend {
    pub expect: String,
    pub send: String,
    pub timeout_ms: Option<u32>,
}

const MAX_LOGON_STEPS: usize = 32;

impl LogonActions {
    /// Whether two automation scripts perform the same actions, ignoring the
    /// local enabled state.
    pub(crate) fn same_actions(&self, other: &Self) -> bool {
        self.initial_command == other.initial_command
            && self.send_initial_carriage_return == other.send_initial_carriage_return
            && self.expect_send == other.expect_send
    }

    fn validate(&self) -> Result<(), String> {
        if self.initial_command.chars().count() > 4000
            || self
                .initial_command
                .chars()
                .any(|ch| ch.is_control() && !matches!(ch, '\r' | '\n' | '\t'))
        {
            return Err(
                "Use a logon command of up to 4,000 characters without control characters.".into(),
            );
        }
        if self.expect_send.len() > MAX_LOGON_STEPS {
            return Err(format!("Use at most {MAX_LOGON_STEPS} logon steps."));
        }
        for step in &self.expect_send {
            if step.expect.trim().is_empty() || step.expect.chars().count() > 200 {
                return Err(
                    "Every logon step needs an expect string of up to 200 characters.".into(),
                );
            }
            if step.send.chars().count() > 4000
                || step
                    .send
                    .chars()
                    .any(|ch| ch.is_control() && !matches!(ch, '\r' | '\n' | '\t'))
            {
                return Err("Logon responses may contain up to 4,000 characters.".into());
            }
            if step
                .timeout_ms
                .is_some_and(|timeout| !(100..=60_000).contains(&timeout))
            {
                return Err("Logon step timeouts must be between 0.1 and 60 seconds.".into());
            }
        }
        Ok(())
    }
}

#[derive(Clone, Default, Deserialize, Serialize, PartialEq)]
#[serde(default, rename_all = "camelCase")]
struct TerminalPreferences {
    theme: Option<TerminalTheme>,
    font_size: Option<u8>,
    scrollback: Option<u32>,
    columns: Option<u16>,
    rows: Option<u16>,
    cursor: Option<CursorShape>,
    term: Option<TerminalType>,
    font_family: Option<String>,
    font_weight: Option<u16>,
    font_weight_bold: Option<u16>,
    line_height: Option<f64>,
    letter_spacing: Option<f64>,
    padding: Option<u8>,
    cursor_blink: Option<bool>,
    cursor_width: Option<u8>,
    cursor_inactive: Option<CursorInactiveStyle>,
    minimum_contrast_ratio: Option<f64>,
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
enum CursorInactiveStyle {
    Outline,
    Block,
    Bar,
    Underline,
    None,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
enum TerminalTheme {
    Dark,
    Light,
    Solarized,
    System,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
enum CursorShape {
    Bar,
    Block,
    Underline,
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
enum TerminalType {
    #[serde(rename = "xterm-256color")]
    Xterm256,
    Xterm,
    #[serde(rename = "vt100")]
    Vt100,
    #[serde(rename = "vt102")]
    Vt102,
    #[serde(rename = "vt220")]
    Vt220,
    #[serde(rename = "vt320")]
    Vt320,
    Ansi,
    #[serde(rename = "scoansi")]
    ScoAnsi,
    Linux,
    Dumb,
}

impl TerminalType {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Xterm256 => "xterm-256color",
            Self::Xterm => "xterm",
            Self::Vt100 => "vt100",
            Self::Vt102 => "vt102",
            Self::Vt220 => "vt220",
            Self::Vt320 => "vt320",
            Self::Ansi => "ansi",
            Self::ScoAnsi => "scoansi",
            Self::Linux => "linux",
            Self::Dumb => "dumb",
        }
    }
}

impl TerminalPreferences {
    fn validate(&self) -> Result<(), String> {
        if self
            .font_size
            .is_some_and(|size| !(10..=32).contains(&size))
            || self
                .scrollback
                .is_some_and(|lines| !(100..=128000).contains(&lines))
        {
            return Err("Use a font size of 10–32 and a scrollback of 100–128,000 lines.".into());
        }
        if self
            .font_weight
            .is_some_and(|weight| !(100..=900).contains(&weight))
            || self
                .font_weight_bold
                .is_some_and(|weight| !(100..=900).contains(&weight))
        {
            return Err("Use font weights of 100–900.".into());
        }
        if self
            .line_height
            .is_some_and(|height| !(0.8..=2.0).contains(&height))
        {
            return Err("Use a line height of 0.8–2.0.".into());
        }
        if self
            .letter_spacing
            .is_some_and(|spacing| !(-1.0..=5.0).contains(&spacing))
        {
            return Err("Use letter spacing of -1 to 5.".into());
        }
        if self.padding.is_some_and(|padding| padding > 24) {
            return Err("Use terminal padding of 0–24 pixels.".into());
        }
        if self
            .cursor_width
            .is_some_and(|width| !(1..=10).contains(&width))
        {
            return Err("Use a cursor width of 1–10.".into());
        }
        if self
            .minimum_contrast_ratio
            .is_some_and(|ratio| !(0.0..=7.0).contains(&ratio))
        {
            return Err("Use a minimum contrast ratio between 0 and 7, or 0 to disable it.".into());
        }
        if self.font_family.as_ref().is_some_and(|family| {
            family.chars().count() > 120 || family.chars().any(char::is_control)
        }) {
            return Err(
                "Use a font family of at most 120 characters without control characters.".into(),
            );
        }
        terminal_size(self.columns.unwrap_or(80), self.rows.unwrap_or(24))?;
        Ok(())
    }
}

#[derive(Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
struct SshOptions {
    identity_file: String,
    certificate_file: String,
    jump_host: String,
    /// How the session picks its key exchange methods.
    key_exchange: KeyExchangePolicy,
    /// How the session picks its host key algorithms.
    host_key_policy: HostKeyPolicy,
    keep_alive: Option<u16>,
    compression: bool,
    forward_agent: bool,
    forward_x11: bool,
    socks_port: Option<u16>,
    /// Legacy single forward, still written by older devices.
    tcp_forward: Option<TcpForward>,
    /// Additional local/remote forwards, applied in order.
    forwards: Vec<TcpForward>,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct TcpForward {
    direction: ForwardDirection,
    listen_port: u16,
    target_host: String,
    target_port: u16,
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
enum ForwardDirection {
    Local,
    Remote,
}

/// How a device chooses key exchange methods when a session starts.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum KeyExchangePolicy {
    /// Leave the choice to the OpenSSH client's own preference order.
    #[default]
    Default,
    /// Ask for a post-quantum hybrid first, keeping the client's classical
    /// defaults as a fallback.
    PostQuantum,
    /// Refuse to connect unless the device and client agree on a
    /// post-quantum hybrid.
    PostQuantumOnly,
}

/// How a device chooses host key algorithms when a session starts.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum HostKeyPolicy {
    /// Leave the choice to the OpenSSH client's own preference order.
    #[default]
    Default,
    /// Ask for an ML-DSA host key first, keeping the destination's effective
    /// host key algorithms as fallback.
    PostQuantum,
    /// Refuse to connect unless the destination's effective list offers an
    /// exact registered ML-DSA host key algorithm.
    PostQuantumOnly,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum SessionKind {
    #[default]
    Ssh,
    Sftp,
    Local,
    /// Telnet over TCP with RFC 854 option negotiation.
    Telnet,
    /// Raw TCP byte pipe.
    Raw,
}

impl SessionKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Ssh => "SSH",
            Self::Sftp => "SFTP",
            Self::Local => "Local shell",
            Self::Telnet => "Telnet",
            Self::Raw => "Raw TCP",
        }
    }
}

impl Endpoint {
    /// Imported automation is stored inert until the operator reviews it.
    pub(crate) fn disable_logon_automation(&mut self) {
        self.logon.enabled = false;
    }

    /// Record this computer's own review decision for logon automation.
    pub(crate) fn set_logon_automation_enabled(&mut self, enabled: bool) {
        self.logon.enabled = enabled;
    }

    pub(crate) fn logon_automation_enabled(&self) -> bool {
        self.logon.enabled
    }

    pub(crate) fn logon_actions(&self) -> &LogonActions {
        &self.logon
    }

    /// Whether two endpoints connect to the same destination with the same
    /// login identity. A local saved-login binding may stay attached only
    /// while these fields match, so an update cannot redirect the stored
    /// password to another host.
    pub(crate) fn same_connection_target(&self, other: &Self) -> bool {
        self.host == other.host
            && self.username == other.username
            && self.port == other.port
            && self.options.jump_host == other.options.jump_host
            && self.options.identity_file == other.options.identity_file
            && self.options.certificate_file == other.options.certificate_file
    }

    pub fn validated(mut self) -> Result<Self, String> {
        self.host = normalize_host(&self.host);
        if !is_valid_host(&self.host) {
            return Err("Enter a hostname, SSH config alias, or IPv4/IPv6 address.".into());
        }

        self.username = self.username.trim().to_owned();
        if !valid_username(&self.username) {
            return Err("Enter a valid SSH username.".into());
        }
        if self.port == Some(0) {
            return Err("The SSH port must be between 1 and 65535.".into());
        }
        self.options.validate()?;
        self.terminal.validate()?;
        self.logon.validate()?;
        self.logging.validate()?;
        Ok(self)
    }

    fn command(&self, kind: SessionKind) -> CommandBuilder {
        self.command_with_vault(kind, false, false, None, None)
    }

    /// The `KexAlgorithms` override this device asks for, resolved against
    /// the OpenSSH client's effective settings for this destination and its
    /// target options. `None` leaves the client's own preference order
    /// untouched. The generic editor probe is accepted for existing callers
    /// but never supplies the destination's algorithm list.
    pub(crate) fn resolved_kex(
        &self,
        _capabilities: &SshCapabilities,
    ) -> Result<Option<String>, String> {
        self.resolved_kex_using(|args| {
            crate::post_quantum::probe_destination(&executable("ssh"), args)
        })
    }

    fn resolved_kex_using(
        &self,
        probe: impl FnOnce(&[String]) -> Option<SshCapabilities>,
    ) -> Result<Option<String>, String> {
        let policy = SshPolicy::from_env()?;
        self.resolved_kex_using_with_policy(policy, probe)
    }

    fn resolved_kex_using_with_policy(
        &self,
        policy: SshPolicy,
        probe: impl FnOnce(&[String]) -> Option<SshCapabilities>,
    ) -> Result<Option<String>, String> {
        if policy == SshPolicy::Default && self.options.key_exchange == KeyExchangePolicy::Default {
            return Ok(None);
        }
        let validated = self.clone().validated()?;
        let target = probe(&validated.target_probe_arguments())
            .ok_or_else(Self::key_exchange_probe_failed)?;
        validated.resolve_kex_capabilities_with_policy(&target, policy)
    }

    /// Resolve a policy against the effective algorithm lists for one target.
    fn resolve_kex_capabilities(
        &self,
        capabilities: &SshCapabilities,
    ) -> Result<Option<String>, String> {
        let policy = SshPolicy::from_env()?;
        self.resolve_kex_capabilities_with_policy(capabilities, policy)
    }

    fn resolve_kex_capabilities_with_policy(
        &self,
        capabilities: &SshCapabilities,
        policy: SshPolicy,
    ) -> Result<Option<String>, String> {
        if policy == SshPolicy::RequireMlKem {
            return capabilities
                .mlkem_hybrid_only()
                .map(Some)
                .ok_or_else(|| Self::required_mlkem_unavailable(capabilities));
        }
        match self.options.key_exchange {
            KeyExchangePolicy::Default => Ok(None),
            KeyExchangePolicy::PostQuantum => capabilities
                .preferred()
                .map(Some)
                .ok_or_else(|| Self::post_quantum_unavailable(capabilities)),
            KeyExchangePolicy::PostQuantumOnly => capabilities
                .post_quantum_only()
                .map(Some)
                .ok_or_else(|| Self::post_quantum_unavailable(capabilities)),
        }
    }

    /// The `HostKeyAlgorithms` override this device asks for, resolved against
    /// the OpenSSH client's effective settings for this destination and its
    /// target options. `None` leaves the client's own preference order
    /// untouched.
    pub(crate) fn resolved_host_keys(
        &self,
        _capabilities: &SshCapabilities,
    ) -> Result<Option<String>, String> {
        self.resolved_host_keys_using(|args| {
            crate::post_quantum::probe_destination(&executable("ssh"), args)
        })
    }

    fn resolved_host_keys_using(
        &self,
        probe: impl FnOnce(&[String]) -> Option<SshCapabilities>,
    ) -> Result<Option<String>, String> {
        if self.options.host_key_policy == HostKeyPolicy::Default {
            return Ok(None);
        }
        let validated = self.clone().validated()?;
        let target =
            probe(&validated.target_probe_arguments()).ok_or_else(Self::host_key_probe_failed)?;
        validated.resolve_host_key_capabilities(&target)
    }

    /// Resolve the host key policy against the effective lists for one target.
    fn resolve_host_key_capabilities(
        &self,
        capabilities: &SshCapabilities,
    ) -> Result<Option<String>, String> {
        match self.options.host_key_policy {
            HostKeyPolicy::Default => Ok(None),
            HostKeyPolicy::PostQuantum => capabilities
                .preferred_host_keys()
                .map(Some)
                .ok_or_else(|| Self::post_quantum_host_key_unavailable(capabilities)),
            HostKeyPolicy::PostQuantumOnly => capabilities
                .post_quantum_host_key_only()
                .map(Some)
                .ok_or_else(|| Self::post_quantum_host_key_unavailable(capabilities)),
        }
    }

    /// Target and target-specific options that influence the client's
    /// effective `ssh -G` answer, mirroring the session command's arguments.
    fn target_probe_arguments(&self) -> Vec<String> {
        let mut args = Vec::new();
        if !self.options.identity_file.is_empty() {
            args.push("-i".into());
            args.push(self.options.identity_file.clone());
        }
        if !self.options.certificate_file.is_empty() {
            args.push("-o".into());
            args.push(format!(
                "CertificateFile=\"{}\"",
                self.options.certificate_file
            ));
        }
        if !self.options.jump_host.is_empty() {
            args.push("-J".into());
            args.push(self.options.jump_host.clone());
        }
        if let Some(port) = self.port {
            args.push("-p".into());
            args.push(port.to_string());
        }
        if !self.username.is_empty() {
            args.push("-o".into());
            args.push(format!("User={}", self.username));
        }
        args.push("--".into());
        args.push(self.host.clone());
        args
    }

    fn key_exchange_probe_failed() -> String {
        "Could not determine the effective key exchange for this destination. Check that the OpenSSH client runs and accepts the destination's configuration, or set this device's key exchange to the OpenSSH default.".into()
    }

    fn host_key_probe_failed() -> String {
        "Could not determine the effective host key algorithms for this destination. Check that the OpenSSH client runs and accepts the destination's configuration, or set this device's host key policy to the OpenSSH default.".into()
    }

    fn post_quantum_host_key_unavailable(capabilities: &SshCapabilities) -> String {
        let client = if capabilities.version.is_empty() {
            "the OpenSSH client".to_owned()
        } else {
            format!("OpenSSH {}", capabilities.version)
        };
        if client_supports_mldsa(&capabilities.version) {
            return format!(
                "{client}'s effective host key algorithms for this destination have no ML-DSA algorithm; the destination's HostKeyAlgorithms configuration disables them. Allow an ML-DSA host key algorithm in ssh_config or set this device's host key policy to the OpenSSH default."
            );
        }
        format!(
            "{client} offers no ML-DSA host key algorithms. Install OpenSSH 10.0 or newer for ML-DSA host keys, or set this device's host key policy to the OpenSSH default."
        )
    }

    fn post_quantum_unavailable(capabilities: &SshCapabilities) -> String {
        let client = if capabilities.version.is_empty() {
            "the OpenSSH client".to_owned()
        } else {
            format!("OpenSSH {}", capabilities.version)
        };
        if client_supports_mlkem(&capabilities.version) {
            return format!(
                "{client}'s effective key exchange for this destination has no post-quantum method; the destination's KexAlgorithms configuration disables them. Allow a post-quantum method in ssh_config or set this device's key exchange to the OpenSSH default."
            );
        }
        format!(
            "{client} offers no post-quantum key exchange. Install OpenSSH 9.9 or newer for ML-KEM-768, or set this device's key exchange to the OpenSSH default."
        )
    }

    fn required_mlkem_unavailable(capabilities: &SshCapabilities) -> String {
        let client = if capabilities.version.is_empty() {
            "the OpenSSH client".to_owned()
        } else {
            format!("OpenSSH {}", capabilities.version)
        };
        if client_supports_mlkem(&capabilities.version) {
            return format!(
                "SUNGRAZER_SSH_POLICY=require-mlkem requires an ML-KEM hybrid key exchange for this destination, but {client}'s effective KexAlgorithms configuration offers no registered ML-KEM hybrid. Allow one in ssh_config."
            );
        }
        format!(
            "SUNGRAZER_SSH_POLICY=require-mlkem requires an ML-KEM hybrid key exchange, but {client} offers none. Install OpenSSH 9.9 or newer with a registered ML-KEM hybrid."
        )
    }

    fn command_with_vault(
        &self,
        kind: SessionKind,
        using_vault: bool,
        legacy_host_keys: bool,
        kex: Option<&str>,
        host_keys: Option<&str>,
    ) -> CommandBuilder {
        if matches!(
            kind,
            SessionKind::Local | SessionKind::Telnet | SessionKind::Raw
        ) {
            unreachable!("this session kind does not use OpenSSH")
        }
        let mode = CommandMode::Session(kind);
        let args = self.openssh_arguments(mode, using_vault, legacy_host_keys, kex, host_keys);
        let program = executable(mode.program());
        let mut command = CommandBuilder::new(program.clone());
        for arg in args {
            command.arg(arg);
        }
        if matches!(kind, SessionKind::Ssh) {
            command.env(
                "TERM",
                self.terminal
                    .term
                    .as_ref()
                    .map_or("xterm-256color", TerminalType::as_str),
            );
        } else {
            command.env("TERM", "xterm-256color");
        }
        command.env("SSH_ASKPASS_REQUIRE", "never");
        if crate::diagnostics::debug_enabled() {
            let argv = command
                .get_argv()
                .iter()
                .map(|arg| arg.to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join(" ");
            crate::diagnostics::debug(
                "ssh",
                format!(
                    "{} client {program} for {}; argv: {argv}",
                    kind.label(),
                    self.host
                ),
            );
        }
        command
    }

    /// `ssh -s -- <destination> sftp` for the binary file transfer channel:
    /// stdin/stdout carry SFTP v3 frames, stderr carries OpenSSH messages.
    /// Manual connections must never read a prompt from stdin (the SFTP
    /// protocol stream): `SSH_ASKPASS_REQUIRE=force` routes password,
    /// passphrase, keyboard-interactive, and host-key prompts through the
    /// askpass broker that the file transfer layer attaches, and fails closed
    /// if no broker is present. `BatchMode=yes` is deliberately not used for
    /// manual connections because it would disable the password,
    /// keyboard-interactive, and host-key prompts the broker answers.
    pub(crate) fn transfer_command(
        &self,
        using_vault: bool,
        legacy_host_keys: bool,
        kex: Option<&str>,
        host_keys: Option<&str>,
    ) -> std::process::Command {
        let mode = CommandMode::Transfer;
        let args = self.openssh_arguments(mode, using_vault, legacy_host_keys, kex, host_keys);
        let mut command = std::process::Command::new(executable(mode.program()));
        command.args(args);
        command.env(
            "SSH_ASKPASS_REQUIRE",
            if using_vault { "never" } else { "force" },
        );
        command
    }

    pub(crate) fn has_jump_host(&self) -> bool {
        !self.options.jump_host.is_empty()
    }

    fn openssh_arguments(
        &self,
        mode: CommandMode,
        using_vault: bool,
        legacy_host_keys: bool,
        kex: Option<&str>,
        host_keys: Option<&str>,
    ) -> Vec<String> {
        let mut args: Vec<String> = Vec::new();
        let kind = match mode {
            CommandMode::Session(kind) => {
                if matches!(kind, SessionKind::Ssh) {
                    args.push("-tt".into());
                }
                // Verbose mode is what makes OpenSSH log the negotiated key
                // exchange. The session hides those debug lines from the
                // terminal and reads the cipher out of them.
                args.push("-v".into());
                Some(kind)
            }
            CommandMode::Transfer => {
                args.push("-s".into());
                None
            }
        };
        if using_vault {
            for option in [
                "StrictHostKeyChecking=ask",
                "PasswordAuthentication=yes",
                // Saved logins may answer the exact PAM account-password
                // prompt, but the askpass broker refuses every other
                // keyboard-interactive challenge.
                "KbdInteractiveAuthentication=yes",
                "PubkeyAuthentication=no",
                "PreferredAuthentications=password,keyboard-interactive",
                "NumberOfPasswordPrompts=1",
                "BatchMode=no",
                "ControlMaster=no",
                "ControlPath=none",
                "PermitLocalCommand=no",
                "ProxyCommand=none",
                "ProxyJump=none",
            ] {
                args.push("-o".into());
                args.push(option.into());
            }
        } else {
            args.push("-o".into());
            args.push("StrictHostKeyChecking=ask".into());
            if kex.is_some() || host_keys.is_some() {
                // An explicit algorithm pin must negotiate fresh so an
                // existing multiplexed master connection cannot bypass it.
                args.push("-o".into());
                args.push("ControlMaster=no".into());
                args.push("-o".into());
                args.push("ControlPath=none".into());
            }
        }
        if legacy_host_keys && host_keys.is_none() {
            args.push("-o".into());
            args.push("HostKeyAlgorithms=+ssh-rsa".into());
        }
        args.push("-o".into());
        args.push("ConnectTimeout=15".into());
        if let Some(kex) = kex {
            args.push("-o".into());
            args.push(format!("KexAlgorithms={kex}"));
        }
        if let Some(host_keys) = host_keys {
            args.push("-o".into());
            args.push(format!("HostKeyAlgorithms={host_keys}"));
        }
        self.options.apply(&mut args, mode);
        let port_flag = if matches!(kind, Some(SessionKind::Sftp)) {
            "-P"
        } else {
            "-p"
        };
        if let Some(port) = self.port {
            args.push(port_flag.into());
            args.push(port.to_string());
        }
        if !self.username.is_empty() {
            args.push("-o".into());
            args.push(format!("User={}", self.username));
        }
        let destination = match kind {
            Some(SessionKind::Sftp) if self.host.contains(':') => format!("[{}]", self.host),
            _ => self.host.clone(),
        };
        args.push("--".into());
        args.push(destination);
        if matches!(mode, CommandMode::Transfer) {
            args.push("sftp".into());
        }
        args
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CommandMode {
    Session(SessionKind),
    Transfer,
}

impl CommandMode {
    fn program(self) -> &'static str {
        match self {
            Self::Transfer => "ssh",
            Self::Session(SessionKind::Sftp) => "sftp",
            Self::Session(_) => "ssh",
        }
    }
}

/// Whether this OpenSSH release includes the ML-KEM hybrid added in 9.9.
fn client_supports_mlkem(version: &str) -> bool {
    let mut parts = version
        .split(|ch: char| !ch.is_ascii_digit())
        .filter(|part| !part.is_empty())
        .filter_map(|part| part.parse::<u32>().ok());
    let Some(major) = parts.next() else {
        return false;
    };
    let minor = parts.next().unwrap_or(0);
    major > 9 || (major == 9 && minor >= 9)
}

/// Whether this OpenSSH release includes ML-DSA host keys.
fn client_supports_mldsa(version: &str) -> bool {
    let mut parts = version
        .split(|ch: char| !ch.is_ascii_digit())
        .filter(|part| !part.is_empty())
        .filter_map(|part| part.parse::<u32>().ok());
    let Some(major) = parts.next() else {
        return false;
    };
    major >= 10
}

pub(crate) fn valid_username(username: &str) -> bool {
    username.len() <= 128
        && !username.starts_with('-')
        && username
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.@-".contains(&byte))
}

/// OpenSSH silently falls back to the local account name when no user is given,
/// so an SSH/SFTP connection with a blank username must ask instead of connecting.
pub(crate) fn needs_ssh_username(kind: SessionKind, username: &str) -> bool {
    matches!(kind, SessionKind::Ssh | SessionKind::Sftp) && username.trim().is_empty()
}

fn normalize_host(host: &str) -> String {
    let host = host.trim();
    host.strip_prefix('[')
        .and_then(|part| part.strip_suffix(']'))
        .filter(|part| is_ipv6_destination(part))
        .unwrap_or(host)
        .to_owned()
}

fn is_valid_host(host: &str) -> bool {
    let dns = host
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte));
    host.len() <= 253 && (dns || is_ipv6_destination(host))
}

/// One hop of a `-J` chain: an OpenSSH alias or hostname, optionally `user@`.
fn valid_hop(hop: &str) -> bool {
    let hop = hop.trim();
    if hop.len() > 253 {
        return false;
    }
    let (user, host) = match hop.split_once('@') {
        Some((user, host)) => (Some(user), host),
        None => (None, hop),
    };
    user.is_none_or(valid_username) && is_valid_host(host)
}

fn is_ipv6_destination(host: &str) -> bool {
    let (address, scope) = host
        .split_once('%')
        .map_or((host, None), |(address, scope)| (address, Some(scope)));
    address.parse::<Ipv6Addr>().is_ok()
        && scope.is_none_or(|zone| {
            !zone.is_empty()
                && zone
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
        })
}

impl SshOptions {
    fn validate(&mut self) -> Result<(), String> {
        for path in [&mut self.identity_file, &mut self.certificate_file] {
            *path = path.trim().into();
            if path.len() > 4096 || path.chars().any(|ch| ch.is_control() || ch == '"') {
                return Err("Enter a valid identity or certificate file path.".into());
            }
        }
        self.jump_host = self.jump_host.trim().into();
        // Accept a comma-separated chain of trusted OpenSSH aliases; full proxy
        // syntax belongs in ssh_config.
        if !self.jump_host.is_empty()
            && (self.jump_host.len() > 1024 || self.jump_host.split(',').any(|hop| !valid_hop(hop)))
        {
            return Err("Enter a hostname or OpenSSH alias for each jump host.".into());
        }
        if self
            .keep_alive
            .is_some_and(|seconds| !(1..=3600).contains(&seconds))
            || self.socks_port == Some(0)
        {
            return Err("Use a keepalive of 1–3600 seconds and a SOCKS port of 1–65535.".into());
        }
        if self.forwards.len() > 16 {
            return Err("Use at most 16 port forwards per device.".into());
        }
        let mut forwards = self.forwards.iter_mut().collect::<Vec<_>>();
        if let Some(forward) = &mut self.tcp_forward {
            forwards.push(forward);
        }
        for forward in forwards {
            forward.target_host = normalize_host(&forward.target_host);
            if !is_valid_host(&forward.target_host)
                || forward.listen_port == 0
                || forward.target_port == 0
            {
                return Err("Enter a destination host and valid ports for TCP forwarding.".into());
            }
        }
        Ok(())
    }

    fn apply(&self, args: &mut Vec<String>, mode: CommandMode) {
        let push = |args: &mut Vec<String>, values: &[&str]| {
            for value in values {
                args.push((*value).to_owned());
            }
        };
        if !self.identity_file.is_empty() {
            push(args, &["-i", &self.identity_file]);
        }
        if !self.certificate_file.is_empty() {
            args.push("-o".into());
            args.push(format!("CertificateFile=\"{}\"", self.certificate_file));
        }
        if !self.jump_host.is_empty() {
            push(args, &["-J", &self.jump_host]);
        }
        if let Some(seconds) = self.keep_alive {
            args.push("-o".into());
            args.push(format!("ServerAliveInterval={seconds}"));
            push(args, &["-o", "ServerAliveCountMax=3"]);
        }
        if self.compression {
            args.push("-C".into());
        }
        if self.forward_agent {
            args.push("-A".into());
        }
        if matches!(mode, CommandMode::Session(SessionKind::Ssh)) {
            if self.forward_x11 {
                args.push("-X".into());
            }
            if let Some(port) = self.socks_port {
                args.push("-D".into());
                args.push(format!("127.0.0.1:{port}"));
            }
            for forward in self.tcp_forward.iter().chain(self.forwards.iter()) {
                let flag = match forward.direction {
                    ForwardDirection::Local => "-L",
                    ForwardDirection::Remote => "-R",
                };
                let target = if forward.target_host.contains(':') {
                    format!("[{}]", forward.target_host)
                } else {
                    forward.target_host.clone()
                };
                args.push(flag.into());
                args.push(format!(
                    "127.0.0.1:{}:{target}:{}",
                    forward.listen_port, forward.target_port
                ));
            }
            if self.socks_port.is_some() || self.tcp_forward.is_some() || !self.forwards.is_empty()
            {
                push(args, &["-o", "ExitOnForwardFailure=yes"]);
            }
        }
    }
}

pub(crate) fn executable(name: &str) -> String {
    if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.into()
    }
}

fn local_shell() -> CommandBuilder {
    let program = if cfg!(windows) {
        std::env::var("COMSPEC").unwrap_or_else(|_| "cmd.exe".into())
    } else {
        std::env::var("SHELL")
            .ok()
            .filter(|path| Path::new(path).is_absolute())
            .unwrap_or_else(|| "/bin/sh".into())
    };
    let mut command = CommandBuilder::new(program);
    command.env("TERM", "xterm-256color");
    command
}

type SessionLog = Arc<Mutex<Option<LogWriter>>>;

/// Bounded in-memory copy of a session's terminal output. The ring lives only
/// in memory for the life of the session and is never written to a log.
const TRANSCRIPT_CAPACITY: usize = 256 * 1024;
type SessionTranscript = Arc<Mutex<Transcript>>;

#[derive(Default)]
pub(crate) struct Transcript {
    bytes: VecDeque<u8>,
    written: u64,
    last_output: Option<Instant>,
}

impl Transcript {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn push(&mut self, bytes: &[u8]) {
        self.push_at(bytes, Instant::now());
    }

    pub(crate) fn push_at(&mut self, bytes: &[u8], at: Instant) {
        if bytes.is_empty() {
            return;
        }
        self.bytes.extend(bytes);
        self.written += bytes.len() as u64;
        let excess = self.bytes.len().saturating_sub(TRANSCRIPT_CAPACITY);
        if excess > 0 {
            self.bytes.drain(..excess);
        }
        self.last_output = Some(at);
    }
}

/// Read-side helpers are consumed by the agent tools in a later phase; they are
/// compiled and tested now, so silence dead-code warnings until then.
#[allow(dead_code)]
impl Transcript {
    /// Total bytes ever appended: the end-of-stream sequence.
    pub(crate) fn written(&self) -> u64 {
        self.written
    }

    /// Sequence of the oldest byte still retained.
    pub(crate) fn oldest(&self) -> u64 {
        self.written - self.bytes.len() as u64
    }

    pub(crate) fn last_output(&self) -> Option<Instant> {
        self.last_output
    }

    pub(crate) fn is_idle(&self, now: Instant, quiet: Duration) -> bool {
        match self.last_output {
            None => true,
            Some(last) => now.saturating_duration_since(last) >= quiet,
        }
    }

    /// Retained bytes from sequence `mark` to `written`.
    pub(crate) fn slice_since(&self, mark: u64) -> TranscriptSlice {
        if mark >= self.written {
            return TranscriptSlice {
                bytes: Vec::new(),
                start: self.written,
                end: self.written,
                truncated: false,
            };
        }
        let oldest = self.oldest();
        let truncated = mark < oldest;
        let start = mark.max(oldest);
        let offset = (start - oldest) as usize;
        TranscriptSlice {
            bytes: self.bytes.iter().skip(offset).copied().collect(),
            start,
            end: self.written,
            truncated,
        }
    }
}

#[allow(dead_code)]
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct TranscriptSlice {
    pub(crate) bytes: Vec<u8>,
    pub(crate) start: u64,
    pub(crate) end: u64,
    pub(crate) truncated: bool,
}

#[allow(dead_code)]
pub(crate) struct TranscriptTail {
    pub(crate) text: String,
    pub(crate) truncated: bool,
}

/// Turn raw terminal bytes into readable text: drop ANSI control sequences,
/// decode UTF-8 lossily, and remove control characters other than tab and
/// newline (CRLF becomes LF, a lone CR is dropped).
#[allow(dead_code)]
pub(crate) fn terminal_text(bytes: &[u8]) -> String {
    fn strip_ansi(bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] != 0x1b {
                out.push(bytes[i]);
                i += 1;
                continue;
            }
            i += 1;
            if i >= bytes.len() {
                break;
            }
            match bytes[i] {
                b'[' => {
                    i += 1;
                    while i < bytes.len() {
                        let byte = bytes[i];
                        if (0x40..=0x7e).contains(&byte) {
                            i += 1;
                            break;
                        } else if (0x20..=0x3f).contains(&byte) {
                            i += 1;
                        } else {
                            break;
                        }
                    }
                }
                b']' => {
                    i += 1;
                    while i < bytes.len() {
                        if bytes[i] == 0x07 {
                            i += 1;
                            break;
                        }
                        if bytes[i] == 0x1b {
                            if i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                                i += 2;
                                break;
                            }
                            break;
                        }
                        i += 1;
                    }
                }
                b'P' | b'X' | b'^' | b'_' => {
                    i += 1;
                    while i < bytes.len() {
                        if bytes[i] == 0x1b {
                            if i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                                i += 2;
                                break;
                            }
                            if i + 1 >= bytes.len() {
                                i += 1;
                                break;
                            }
                        }
                        i += 1;
                    }
                }
                0x20..=0x2f => {
                    i += 1;
                    while i < bytes.len() {
                        let byte = bytes[i];
                        if (0x20..=0x2f).contains(&byte) {
                            i += 1;
                        } else if (0x30..=0x7e).contains(&byte) {
                            i += 1;
                            break;
                        } else {
                            break;
                        }
                    }
                }
                0x30..=0x7e => i += 1,
                _ => {}
            }
        }
        out
    }

    let cleaned = strip_ansi(bytes);
    let text = String::from_utf8_lossy(&cleaned);
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                    out.push('\n');
                }
            }
            '\n' | '\t' => out.push(ch),
            '\u{0}'..='\u{1f}' | '\u{7f}' => {}
            _ => out.push(ch),
        }
    }
    out
}

/// Return the last `max_lines` lines of the terminal text, capped to
/// `max_bytes` UTF-8 bytes from the end. A cut mid-line drops everything up to
/// and including the next newline so the result starts on a line boundary.
#[allow(dead_code)]
pub(crate) fn transcript_tail(bytes: &[u8], max_lines: usize, max_bytes: usize) -> TranscriptTail {
    let text = terminal_text(bytes);
    let mut lines: Vec<&str> = text.split('\n').collect();
    if text.is_empty() || text.ends_with('\n') {
        lines.pop();
    }
    let total = lines.len();
    let mut truncated = false;
    if max_lines == 0 {
        if total > 0 {
            truncated = true;
        }
        lines.clear();
    } else if total > max_lines {
        lines.drain(..total - max_lines);
        truncated = true;
    }
    let mut tail = lines.join("\n");
    if tail.len() > max_bytes {
        truncated = true;
        if max_bytes == 0 {
            tail.clear();
        } else {
            let mut start = tail.len() - max_bytes;
            while start < tail.len() && !tail.is_char_boundary(start) {
                start += 1;
            }
            let kept = &tail[start..];
            let cut_mid_line = start > 0 && tail.as_bytes()[start - 1] != b'\n';
            let kept = if cut_mid_line {
                match kept.find('\n') {
                    Some(offset) => &kept[offset + 1..],
                    None => kept,
                }
            } else {
                kept
            };
            tail = kept.to_owned();
        }
    }
    TranscriptTail {
        text: tail,
        truncated,
    }
}

/// Explicit operator sharing for one live session. Both surfaces start
/// unshared; attaching a session to the built-in agent or toggling the MCP
/// control is a separate, revocable decision.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AgentShare {
    pub(crate) builtin: bool,
    pub(crate) mcp: bool,
}

struct Session {
    kind: SessionKind,
    master: Option<Box<dyn MasterPty + Send>>,
    writer: Arc<Mutex<Box<dyn Write + Send>>>,
    stop: SessionStop,
    log: SessionLog,
    transcript: SessionTranscript,
    host: String,
    telnet: Option<Arc<Mutex<TelnetCodec>>>,
    server_banner: Arc<Mutex<Option<String>>>,
    _askpass: Option<Askpass>,
    /// Saved device profile the session was opened from, used to resolve
    /// inherited folder/device policies. `None` for manual connections.
    profile_id: Option<Uuid>,
    agent_share: AgentShare,
}

/// Retained transcript bytes for an AI agent read.
#[allow(dead_code)]
pub(crate) struct AgentTranscript {
    pub(crate) bytes: Vec<u8>,
    /// True when older bytes from the start of the session were already dropped.
    pub(crate) dropped: bool,
}

/// Outcome of an agent-supplied command typed into a live SSH session.
#[allow(dead_code)]
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct AgentCommandOutcome {
    pub(crate) bytes: Vec<u8>,
    pub(crate) truncated: bool,
    pub(crate) timed_out: bool,
    pub(crate) closed: bool,
}

/// Quiet window after the last output before a session is considered idle.
const AGENT_IDLE_QUIET: Duration = Duration::from_millis(400);
/// Longest the agent waits for a busy session to become idle before typing.
const AGENT_IDLE_WAIT: Duration = Duration::from_secs(5);
/// Quiet window after the last output before command capture finishes.
const AGENT_OUTPUT_QUIET: Duration = Duration::from_millis(700);
/// Polling interval while waiting for idle, output, or cancellation.
const AGENT_POLL: Duration = Duration::from_millis(25);

enum SessionStop {
    Process(Box<dyn ChildKiller + Send + Sync>),
    Serial(Arc<AtomicBool>),
    Network(TcpStream),
}

impl SessionStop {
    fn stop(&mut self) -> std::io::Result<()> {
        match self {
            Self::Process(killer) => killer.kill(),
            Self::Serial(cancelled) => {
                cancelled.store(true, Ordering::Relaxed);
                Ok(())
            }
            Self::Network(stream) => stream.shutdown(Shutdown::Both),
        }
    }
}

#[derive(Clone, Default)]
pub struct Sessions(Arc<Mutex<HashMap<Uuid, Session>>>);

impl Sessions {
    pub(crate) fn close(&self, id: Uuid) -> Result<(), String> {
        if let Some(session) = self.0.lock().map_err(|err| err.to_string())?.get_mut(&id) {
            session
                .stop
                .stop()
                .map_err(|err| format!("Could not stop the session: {err}"))?;
            if let Ok(mut log) = session.log.lock()
                && let Some(writer) = log.as_mut()
            {
                let _ = writer.flush();
            }
        }
        Ok(())
    }

    pub fn close_all(&self) {
        if let Ok(mut sessions) = self.0.lock() {
            if !sessions.is_empty() {
                crate::diagnostics::info_message(
                    "ssh",
                    format!(
                        "Closing {} session(s) because the window closed",
                        sessions.len()
                    ),
                );
            }
            for (id, session) in sessions.iter_mut() {
                crate::diagnostics::debug(
                    "ssh",
                    format!(
                        "session {} stopping: window closed",
                        &id.simple().to_string()[..8]
                    ),
                );
                let _ = session.stop.stop();
                if let Ok(mut log) = session.log.lock()
                    && let Some(writer) = log.as_mut()
                {
                    let _ = writer.flush();
                }
                crate::agent_connection::session_ended(*id);
            }
        }
    }

    fn remove(&self, id: Uuid) {
        let session = self
            .0
            .lock()
            .ok()
            .and_then(|mut sessions| sessions.remove(&id));
        crate::agent_connection::session_ended(id);
        drop(session);
    }

    /// The agent may only attach to a live SSH session.
    #[allow(dead_code)]
    pub(crate) fn agent_attach_check(&self, id: Uuid) -> Result<(), String> {
        let sessions = self.0.lock().map_err(|err| err.to_string())?;
        let session = sessions.get(&id).ok_or("This session has ended.")?;
        if session.kind != SessionKind::Ssh {
            return Err("The AI agent can only attach to an SSH session.".into());
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn set_profile_for_test(&self, id: Uuid, profile_id: Uuid) {
        if let Ok(mut sessions) = self.0.lock()
            && let Some(session) = sessions.get_mut(&id)
        {
            session.profile_id = Some(profile_id);
        }
    }

    /// Saved device profile behind a live session, if it was opened from one.
    pub(crate) fn agent_profile_id(&self, id: Uuid) -> Option<Uuid> {
        self.0
            .lock()
            .ok()?
            .get(&id)
            .and_then(|session| session.profile_id)
    }

    /// Current built-in and MCP sharing flags for a live session. Both default
    /// to false, and a missing session is an error rather than an implied share.
    pub(crate) fn agent_share(&self, id: Uuid) -> Result<AgentShare, String> {
        let sessions = self.0.lock().map_err(|err| err.to_string())?;
        let session = sessions.get(&id).ok_or("This session has ended.")?;
        Ok(session.agent_share)
    }

    /// Replace the sharing flags for a live SSH session. Non-SSH transports
    /// cannot be shared with either agent surface.
    pub(crate) fn set_agent_share(
        &self,
        id: Uuid,
        share: AgentShare,
    ) -> Result<AgentShare, String> {
        let mut sessions = self.0.lock().map_err(|err| err.to_string())?;
        let session = sessions.get_mut(&id).ok_or("This session has ended.")?;
        if session.kind != SessionKind::Ssh {
            return Err("Only SSH sessions can be shared with an AI agent.".into());
        }
        session.agent_share = share;
        Ok(share)
    }

    /// Enable built-in sharing when an operator explicitly attaches a session.
    pub(crate) fn share_with_builtin(&self, id: Uuid) -> Result<AgentShare, String> {
        let mut sessions = self.0.lock().map_err(|err| err.to_string())?;
        let session = sessions.get_mut(&id).ok_or("This session has ended.")?;
        if session.kind != SessionKind::Ssh {
            return Err("The AI agent can only attach to an SSH session.".into());
        }
        session.agent_share.builtin = true;
        Ok(session.agent_share)
    }

    /// Live SSH sessions, used to enumerate sharing controls.
    pub(crate) fn agent_live_ssh_sessions(
        &self,
    ) -> Result<Vec<(Uuid, String, AgentShare)>, String> {
        let sessions = self.0.lock().map_err(|err| err.to_string())?;
        Ok(sessions
            .iter()
            .filter(|(_, session)| session.kind == SessionKind::Ssh)
            .map(|(id, session)| (*id, session.host.clone(), session.agent_share))
            .collect())
    }

    /// SSH server software string captured from the client's verbose output.
    pub(crate) fn agent_server_banner(&self, id: Uuid) -> Result<Option<String>, String> {
        let banner = {
            let sessions = self.0.lock().map_err(|err| err.to_string())?;
            let session = sessions.get(&id).ok_or("This session has ended.")?;
            session.server_banner.clone()
        };
        let banner = banner
            .lock()
            .map_err(|_| "Could not access the session banner.".to_owned())?;
        Ok(banner.clone())
    }

    /// Snapshot of the open SSH sessions as (id, host), ordered by host then id.
    pub(crate) fn agent_open_sessions(&self) -> Result<Vec<(Uuid, String)>, String> {
        let sessions = self
            .0
            .lock()
            .map_err(|_| "Could not access the open sessions.".to_string())?;
        let mut open: Vec<(Uuid, String)> = sessions
            .iter()
            .filter(|(_, session)| session.kind == SessionKind::Ssh)
            .map(|(id, session)| (*id, session.host.clone()))
            .collect();
        open.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
        Ok(open)
    }

    /// Snapshot of the retained transcript for an SSH session.
    #[allow(dead_code)]
    pub(crate) fn agent_transcript(&self, id: Uuid) -> Result<AgentTranscript, String> {
        let transcript = {
            let sessions = self.0.lock().map_err(|err| err.to_string())?;
            let session = sessions.get(&id).ok_or("This session has ended.")?;
            if session.kind != SessionKind::Ssh {
                return Err("The AI agent can only attach to an SSH session.".into());
            }
            session.transcript.clone()
        };
        let transcript = transcript.lock().map_err(|err| err.to_string())?;
        let slice = transcript.slice_since(0);
        Ok(AgentTranscript {
            bytes: slice.bytes,
            dropped: slice.truncated,
        })
    }

    /// Run an agent-supplied command in a live SSH session and capture the
    /// output produced after the command was typed.
    #[allow(dead_code)]
    pub(crate) async fn agent_run_command(
        &self,
        id: Uuid,
        command: &str,
        timeout: Duration,
        cancel: &AtomicBool,
    ) -> Result<AgentCommandOutcome, String> {
        self.drive_agent_command(id, command, timeout, AGENT_IDLE_WAIT, cancel)
            .await
    }

    async fn drive_agent_command(
        &self,
        id: Uuid,
        command: &str,
        timeout: Duration,
        idle_wait: Duration,
        cancel: &AtomicBool,
    ) -> Result<AgentCommandOutcome, String> {
        self.agent_attach_check(id)?;
        let (writer, transcript) = {
            let sessions = self.0.lock().map_err(|err| err.to_string())?;
            let session = sessions.get(&id).ok_or("This session has ended.")?;
            (session.writer.clone(), session.transcript.clone())
        };
        let transcript_error =
            |_err: std::sync::PoisonError<_>| "Could not access the session transcript.".to_owned();

        // Wait until the terminal has been quiet long enough to type into it.
        let idle_start = Instant::now();
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Err("Cancelled.".into());
            }
            let idle = {
                let transcript = transcript.lock().map_err(transcript_error)?;
                transcript.is_idle(Instant::now(), AGENT_IDLE_QUIET)
            };
            if idle {
                break;
            }
            if idle_start.elapsed() >= idle_wait {
                return Err("The session is busy and did not become idle.".into());
            }
            tokio::time::sleep(AGENT_POLL).await;
        }

        let mark = transcript.lock().map_err(transcript_error)?.written();
        let mut input = Vec::with_capacity(command.len() + 1);
        input.extend_from_slice(command.as_bytes());
        input.push(b'\r');
        writer
            .lock()
            .map_err(|err| err.to_string())?
            .write_all(&input)
            .map_err(|err| format!("Could not send terminal input: {err}"))?;

        let deadline = Instant::now() + timeout;
        let mut timed_out = false;
        let mut closed = false;
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Err("Cancelled.".into());
            }
            let present = {
                let sessions = self.0.lock().map_err(|err| err.to_string())?;
                sessions.contains_key(&id)
            };
            if !present {
                closed = true;
                break;
            }
            let done = {
                let transcript = transcript.lock().map_err(transcript_error)?;
                let slice = transcript.slice_since(mark);
                slice.end > mark && transcript.is_idle(Instant::now(), AGENT_OUTPUT_QUIET)
            };
            if done {
                break;
            }
            if Instant::now() >= deadline {
                timed_out = true;
                break;
            }
            tokio::time::sleep(AGENT_POLL).await;
        }

        // Snapshot from the cloned transcript even if the session was removed,
        // so output observed before close is preserved.
        let slice = transcript
            .lock()
            .map_err(transcript_error)?
            .slice_since(mark);
        Ok(AgentCommandOutcome {
            bytes: slice.bytes,
            truncated: slice.truncated,
            timed_out,
            closed,
        })
    }

    #[cfg(test)]
    pub(crate) fn insert_for_test(
        &self,
        id: Uuid,
        kind: SessionKind,
        transcript: SessionTranscript,
    ) {
        self.insert_for_test_with_writer(
            id,
            kind,
            transcript,
            Arc::new(Mutex::new(Box::new(std::io::sink()))),
        );
    }

    #[cfg(test)]
    pub(crate) fn insert_for_test_with_writer(
        &self,
        id: Uuid,
        kind: SessionKind,
        transcript: SessionTranscript,
        writer: Arc<Mutex<Box<dyn Write + Send>>>,
    ) {
        self.0.lock().expect("sessions lock").insert(
            id,
            Session {
                kind,
                master: None,
                writer,
                stop: SessionStop::Serial(Arc::new(AtomicBool::new(false))),
                log: SessionLog::default(),
                transcript,
                host: "test".to_owned(),
                telnet: None,
                server_banner: Arc::new(Mutex::new(None)),
                _askpass: None,
                profile_id: None,
                agent_share: AgentShare::default(),
            },
        );
    }

    #[cfg(test)]
    pub(crate) fn set_server_banner_for_test(&self, id: Uuid, software: Option<&str>) {
        let banner = {
            let sessions = self.0.lock().expect("sessions lock");
            sessions
                .get(&id)
                .expect("test session")
                .server_banner
                .clone()
        };
        *banner.lock().expect("banner lock") = software.map(str::to_owned);
    }
}

#[derive(Clone, Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum SessionEvent {
    Output {
        data: String,
    },
    /// The algorithms this connection negotiated, once OpenSSH logs them.
    Cipher {
        cipher: CipherInfo,
        /// Sanitized remote SSH software banner, when OpenSSH logged one.
        #[serde(skip_serializing_if = "Option::is_none")]
        software: Option<String>,
    },
    Exit {
        status: String,
    },
    LogError {
        message: String,
    },
}

fn terminal_size(cols: u16, rows: u16) -> Result<PtySize, String> {
    if !(2..=1000).contains(&cols) || !(1..=500).contains(&rows) {
        return Err("Terminal size is out of range.".into());
    }
    Ok(PtySize {
        cols,
        rows,
        pixel_width: 0,
        pixel_height: 0,
    })
}

#[tauri::command]
pub fn validate_endpoint(endpoint: Endpoint) -> Result<Endpoint, String> {
    endpoint.validated()
}

/// Pick the endpoint a session starts from. A vault session uses the saved
/// profile when one is selected, otherwise it may run one-time against the
/// supplied endpoint as long as that endpoint names a saved login.
pub(crate) fn session_endpoint(
    use_vault: bool,
    profile_id: Option<Uuid>,
    endpoint: Option<Endpoint>,
    saved: impl FnOnce(Uuid) -> Result<Endpoint, String>,
) -> Result<Endpoint, String> {
    match (use_vault, profile_id) {
        (true, Some(profile)) => saved(profile),
        (true, None) => {
            let endpoint = endpoint.ok_or("Enter a remote destination.")?;
            if endpoint.credential_id.is_none() {
                return Err("Select a saved login to use the credential vault.".into());
            }
            Ok(endpoint)
        }
        (false, _) => endpoint.ok_or_else(|| "Enter a remote destination.".into()),
    }
}

/// Longest an agent-requested connection may wait for OpenSSH to confirm
/// authentication before it is closed and reported as failed.
const AUTH_TIMEOUT: Duration = Duration::from_secs(300);

/// One-shot authentication result for an agent-requested SSH session.
struct AuthSignal {
    sender: Mutex<Option<tokio::sync::oneshot::Sender<Result<(), String>>>>,
}

impl AuthSignal {
    fn new() -> (Arc<Self>, tokio::sync::oneshot::Receiver<Result<(), String>>) {
        let (sender, receiver) = tokio::sync::oneshot::channel();
        (
            Arc::new(Self {
                sender: Mutex::new(Some(sender)),
            }),
            receiver,
        )
    }

    fn succeed(&self) {
        if let Ok(mut sender) = self.sender.lock()
            && let Some(sender) = sender.take()
        {
            let _ = sender.send(Ok(()));
        }
    }

    fn fail(&self, detail: &str) {
        if let Ok(mut sender) = self.sender.lock()
            && let Some(sender) = sender.take()
        {
            let _ = sender.send(Err(detail.to_owned()));
        }
    }
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn start_session(
    app: tauri::AppHandle,
    endpoint: Option<Endpoint>,
    kind: SessionKind,
    use_vault: bool,
    profile_id: Option<Uuid>,
    login_memory: Option<Uuid>,
    cols: u16,
    rows: u16,
    output: Channel<SessionEvent>,
    agent_request: Option<Uuid>,
) -> Result<Uuid, String> {
    let size = terminal_size(cols, rows)?;
    let agent = match agent_request {
        Some(request) => {
            if kind != SessionKind::Ssh {
                return Err("Only SSH sessions can be opened for an MCP client.".into());
            }
            Some((request, crate::agent_connection::claim_open(request)?))
        }
        None => None,
    };
    let agent_profile = agent.as_ref().map(|(_, claimed)| claimed.profile.clone());
    let agent_device = agent_profile.as_ref().map(|_| agent.as_ref().unwrap().1.device);
    let agent_session = agent.is_some();
    let (auth_signal, auth_receiver) = if agent_session {
        let (signal, receiver) = AuthSignal::new();
        (Some(signal), Some(receiver))
    } else {
        (None, None)
    };
    let auth_for_process = auth_signal.clone();
    let result = {
        let app = app.clone();
        tauri::async_runtime::spawn_blocking(move || {
        match kind {
            SessionKind::Local => start_process(
                &app.state::<Sessions>(),
                |_legacy| Ok((local_shell(), None::<Askpass>)),
                "local shell".to_owned(),
                SessionKind::Local,
                size,
                output,
                false,
                None,
                false,
                None,
            ),
            SessionKind::Telnet | SessionKind::Raw => {
                Err("Telnet and Raw sessions use the TCP transport.".into())
            }
            _ => {
                let (endpoint, use_vault, profile_id) =
                    if let (Some(profile), Some(device)) = (agent_profile, agent_device) {
                        let mut saved = profile.endpoint;
                        // The operator may type the username in the existing
                        // connect prompt when the saved device has none.
                        if saved.username.is_empty()
                            && let Some(username) = endpoint
                                .as_ref()
                                .map(|provided| provided.username.trim())
                                .filter(|username| !username.is_empty())
                        {
                            saved.username = username.to_owned();
                        }
                        let use_vault = saved.credential_id.is_some();
                        (saved, use_vault, Some(device))
                    } else {
                        let endpoint = session_endpoint(use_vault, profile_id, endpoint, |profile| {
                            app.state::<crate::profiles::Profiles>()
                                .saved_endpoint(profile)
                        })?;
                        (endpoint, use_vault, profile_id)
                    };
                let mut endpoint = endpoint
                .validated()
                .map_err(|err| {
                    crate::diagnostics::warn("ssh", &err);
                    err
                })?;
                let host = endpoint.host.clone();
                crate::diagnostics::info_message(
                    "ssh",
                    format!(
                        "Starting {} session to {}@{}:{} (saved login: {})",
                        kind.label(),
                        if endpoint.username.is_empty() { "-" } else { &endpoint.username },
                        endpoint.host,
                        endpoint.port.unwrap_or(22),
                        use_vault
                    ),
                );
                let kex = endpoint.resolved_kex(crate::post_quantum::capabilities())?;
                let host_keys =
                    endpoint.resolved_host_keys(crate::post_quantum::capabilities())?;
                if crate::diagnostics::debug_enabled() {
                    let auth = if use_vault {
                        "saved login"
                    } else if !endpoint.options.identity_file.is_empty() {
                        "key"
                    } else if endpoint.username.is_empty() {
                        "none"
                    } else {
                        "manual"
                    };
                    let term = if matches!(kind, SessionKind::Ssh) {
                        endpoint
                            .terminal
                            .term
                            .as_ref()
                            .map_or("xterm-256color", TerminalType::as_str)
                    } else {
                        "xterm-256color"
                    };
                    crate::diagnostics::debug(
                        "ssh",
                        format!(
                            "session options for {}@{}:{}: kind {}, auth {}, username {}, logon automation {} ({} step(s), initial command {}), jump host {}, key exchange policy {:?} (override {}), host-key policy {:?} (override {}), terminal {term} {cols}x{rows}",
                            if endpoint.username.is_empty() { "-" } else { &endpoint.username },
                            endpoint.host,
                            endpoint.port.unwrap_or(22),
                            kind.label(),
                            auth,
                            !endpoint.username.is_empty(),
                            endpoint.logon.enabled,
                            endpoint.logon.expect_send.len(),
                            if endpoint.logon.initial_command.is_empty() { "not set" } else { "set" },
                            !endpoint.options.jump_host.is_empty(),
                            endpoint.options.key_exchange,
                            if kex.is_some() { "set" } else { "none" },
                            endpoint.options.host_key_policy,
                            if host_keys.is_some() { "set" } else { "none" },
                        ),
                    );
                }
                if use_vault {
                    let id = endpoint
                        .credential_id
                        .ok_or("This device no longer has a saved login.")?;
                    if !endpoint.options.jump_host.is_empty() {
                        return Err("Use a manual connection for a device with a jump host.".into());
                    }
                    let (username, password) =
                        app.state::<Vault>().resolve(id).map_err(|err| {
                            crate::diagnostics::warn(
                                "ssh",
                                format!("Saved login for {}: {err}", endpoint.host),
                            );
                            err
                        })?;
                    if !username.is_empty() {
                        endpoint.username = username;
                    }
                    if endpoint.username.is_empty() {
                        return Err(
                            "Enter an SSH username in the device or the saved login.".into()
                        );
                    }
                    let confirm = host_key_confirmation(app.clone(), endpoint.host.clone(), "ssh");
                    let build = move |legacy: bool| {
                        let mut command = endpoint.command_with_vault(
                            kind,
                            true,
                            legacy,
                            kex.as_deref(),
                            host_keys.as_deref(),
                        );
                        let broker = crate::askpass::attach(
                            &mut command,
                            &endpoint.username,
                            &endpoint.host,
                            password.clone(),
                            Arc::clone(&confirm),
                            None,
                        )?;
                        Ok((command, Some(broker)))
                    };
                    start_process(
                        &app.state::<Sessions>(),
                        build,
                        host,
                        kind,
                        size,
                        output,
                        true,
                        profile_id,
                        agent_session,
                        auth_for_process.clone(),
                    )
                } else {
                    if needs_ssh_username(kind, &endpoint.username) {
                        return Err("Enter an SSH username.".into());
                    }
                    let memory = login_memory.unwrap_or_else(Uuid::new_v4);
                    let prompts = app
                        .state::<crate::session_login::LoginPrompts>()
                        .inner()
                        .clone();
                    let confirm = host_key_confirmation(app.clone(), endpoint.host.clone(), "ssh");
                    let provider = crate::session_login::terminal_prompt_answer(
                        app.clone(),
                        prompts,
                        memory,
                        endpoint.host.clone(),
                        endpoint.username.clone(),
                        profile_id,
                        !endpoint.has_jump_host(),
                    );
                    let build = move |legacy: bool| {
                        let mut command =
                            endpoint.command_with_vault(
                                kind,
                                false,
                                legacy,
                                kex.as_deref(),
                                host_keys.as_deref(),
                            );
                        let broker = crate::askpass::attach(
                            &mut command,
                            &endpoint.username,
                            &endpoint.host,
                            Zeroizing::new(String::new()),
                            Arc::clone(&confirm),
                            Some(Arc::clone(&provider)),
                        )?;
                        Ok((command, Some(broker)))
                    };
                    start_process(
                        &app.state::<Sessions>(),
                        build,
                        host,
                        kind,
                        size,
                        output,
                        true,
                        profile_id,
                        agent_session,
                        auth_for_process,
                    )
                }
            }
        }
        })
        .await
        .map_err(|_| "Could not start the terminal session.".to_string())
    };
    let result = match result {
        Ok(result) => result,
        Err(_) => {
            if let Some((request, _)) = agent {
                crate::agent_connection::fail_request(request, "the connection task stopped unexpectedly");
            }
            return Err("Could not start the terminal session.".into());
        }
    };
    match result {
        Ok(id) => {
            if let Some((request, _)) = agent {
                let authenticated = match auth_receiver {
                    Some(receiver) => matches!(
                        tokio::time::timeout(AUTH_TIMEOUT, receiver).await,
                        Ok(Ok(Ok(())))
                    ),
                    None => true,
                };
                if !authenticated {
                    let sessions = app.state::<Sessions>();
                    let _ = sessions.close(id);
                    crate::agent_connection::session_ended(id);
                    crate::agent_connection::fail_request(
                        request,
                        "the connection did not authenticate",
                    );
                    return Err("The connection could not be opened.".into());
                }
                let sessions = app.state::<Sessions>();
                let observed = sessions.agent_profile_id(id);
                if crate::agent_connection::complete_request(
                    sessions.inner(),
                    request,
                    id,
                    observed,
                )
                .is_err()
                {
                    let _ = sessions.close(id);
                    crate::agent_connection::session_ended(id);
                    return Err("The connection could not be opened.".into());
                }
            }
            Ok(id)
        }
        Err(err) => {
            if let Some((request, _)) = agent {
                crate::agent_connection::fail_request(request, &err);
                return Err("The connection could not be opened.".into());
            }
            Err(err)
        }
    }
}

/// One chunk of output from a PTY reader thread.
enum Chunk {
    Data(Vec<u8>),
    End,
}

/// A spawned OpenSSH process and the plumbing that streams its output.
struct Spawned {
    master: Box<dyn MasterPty + Send>,
    writer: Box<dyn Write + Send>,
    child: Box<dyn Child + Send + Sync>,
    output: mpsc::Receiver<Chunk>,
    askpass: Option<Askpass>,
}

/// Outcome of watching the first bytes of a connection attempt.
enum Trial {
    /// The server offered only legacy host keys; retry once offering ssh-rsa.
    Legacy,
    /// Not the legacy-only failure; keep this attempt and stream its output.
    Proceed(Vec<u8>),
}

/// The message OpenSSH prints when it rejects every host key the server offers
/// because they are all legacy (ssh-rsa/SHA-1 or ssh-dss, which current OpenSSH
/// builds can no longer use even when told to).
pub(crate) const LEGACY_HOST_KEY_MARKER: &str = "no matching host key type found";
const LEGACY_PROBE_LIMIT: usize = 16 * 1024;
const LEGACY_PROBE_DEADLINE: Duration = Duration::from_secs(2);
const LEGACY_PROBE_IDLE: Duration = Duration::from_millis(400);

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

fn spawn_pty(
    command: CommandBuilder,
    size: PtySize,
    askpass: Option<Askpass>,
) -> Result<Spawned, String> {
    let program = command.get_argv()[0].to_string_lossy().into_owned();
    let pair = native_pty_system()
        .openpty(size)
        .map_err(|err| format!("Could not open a terminal: {err}"))?;
    let mut reader = pair
        .master
        .try_clone_reader()
        .map_err(|err| err.to_string())?;
    let writer = pair.master.take_writer().map_err(|err| err.to_string())?;
    let child = pair.slave.spawn_command(command).map_err(|err| {
        format!("Could not start {program}. Check that it is installed and available. ({err})")
    })?;
    crate::diagnostics::debug(
        "ssh",
        format!(
            "spawned {program} in a {}x{} pty (pid {})",
            size.cols,
            size.rows,
            child
                .process_id()
                .map_or_else(|| "-".to_owned(), |pid| pid.to_string())
        ),
    );
    drop(pair.slave);

    let (sender, output) = mpsc::channel();
    thread::Builder::new()
        .name("ssh-output".into())
        .spawn(move || {
            let mut buffer = [0; 16 * 1024];
            loop {
                match reader.read(&mut buffer) {
                    Ok(0) => {
                        let _ = sender.send(Chunk::End);
                        break;
                    }
                    Ok(len) => {
                        if sender.send(Chunk::Data(buffer[..len].to_vec())).is_err() {
                            break;
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        let _ = sender.send(Chunk::End);
                        break;
                    }
                }
            }
        })
        .map_err(|err| format!("Could not start reading the terminal: {err}"))?;

    Ok(Spawned {
        master: pair.master,
        writer,
        child,
        output,
        askpass,
    })
}

/// Read just enough of the connection to tell whether it died because the
/// server only offers legacy host keys. Any other output — a banner, a prompt,
/// a different error, or plain silence while authentication runs — keeps the
/// modern-only attempt.
fn classify_host_key_trial(output: &mpsc::Receiver<Chunk>) -> Trial {
    let deadline = Instant::now() + LEGACY_PROBE_DEADLINE;
    let mut prefix = Vec::new();
    loop {
        let now = Instant::now();
        if now >= deadline {
            crate::diagnostics::debug(
                "ssh",
                format!(
                    "host-key trial: proceeding with modern host keys after {} buffered byte(s) (deadline)",
                    prefix.len()
                ),
            );
            return Trial::Proceed(prefix);
        }
        let remaining = deadline - now;
        let wait = if prefix.is_empty() {
            remaining
        } else {
            LEGACY_PROBE_IDLE.min(remaining)
        };
        match output.recv_timeout(wait) {
            Ok(Chunk::Data(bytes)) => {
                prefix.extend_from_slice(&bytes);
                let visible = strip_debug_lines(&prefix);
                if contains_bytes(&visible, LEGACY_HOST_KEY_MARKER.as_bytes()) {
                    crate::diagnostics::debug(
                        "ssh",
                        format!(
                            "host-key trial: server offers only legacy host keys after {} buffered byte(s); retrying with ssh-rsa",
                            prefix.len()
                        ),
                    );
                    return Trial::Legacy;
                }
                if visible.len() > LEGACY_PROBE_LIMIT || visible.contains(&b'\n') {
                    crate::diagnostics::debug(
                        "ssh",
                        format!(
                            "host-key trial: proceeding with modern host keys after {} buffered byte(s)",
                            prefix.len()
                        ),
                    );
                    return Trial::Proceed(prefix);
                }
            }
            Ok(Chunk::End) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                let visible = strip_debug_lines(&prefix);
                return decide_trial(&visible, prefix);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                crate::diagnostics::debug(
                    "ssh",
                    format!(
                        "host-key trial: proceeding with modern host keys after {} buffered byte(s) (idle)",
                        prefix.len()
                    ),
                );
                return Trial::Proceed(prefix);
            }
        }
    }
}

fn decide_trial(visible: &[u8], prefix: Vec<u8>) -> Trial {
    if contains_bytes(visible, LEGACY_HOST_KEY_MARKER.as_bytes()) {
        crate::diagnostics::debug(
            "ssh",
            format!(
                "host-key trial: server offers only legacy host keys after {} buffered byte(s); retrying with ssh-rsa",
                prefix.len()
            ),
        );
        Trial::Legacy
    } else {
        crate::diagnostics::debug(
            "ssh",
            format!(
                "host-key trial: proceeding with modern host keys after {} buffered byte(s) (stream ended)",
                prefix.len()
            ),
        );
        Trial::Proceed(prefix)
    }
}

/// Drop OpenSSH's verbose lines from a byte prefix, so the trial and the operator
/// only react to what the client actually reports as a message.
fn strip_debug_lines(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    for line in bytes.split_inclusive(|&byte| byte == b'\n') {
        if !line.starts_with(DEBUG_PREFIX) {
            out.extend_from_slice(line);
        }
    }
    out
}

fn start_process(
    state: &Sessions,
    build: impl Fn(bool) -> Result<(CommandBuilder, Option<Askpass>), String>,
    host: String,
    kind: SessionKind,
    size: PtySize,
    output: Channel<SessionEvent>,
    verbose: bool,
    profile_id: Option<Uuid>,
    agent_session: bool,
    auth: Option<Arc<AuthSignal>>,
) -> Result<Uuid, String> {
    {
        let sessions = state.0.lock().map_err(|err| err.to_string())?;
        if sessions.len() >= 16 {
            return Err("Close an open session before starting another.".into());
        }
    }

    let (command, askpass) = build(false)?;
    let legacy_retry = !command
        .get_argv()
        .iter()
        .any(|arg| arg.to_string_lossy().starts_with("HostKeyAlgorithms="));
    let mut spawned = match spawn_pty(command, size, askpass) {
        Ok(spawned) => spawned,
        Err(err) => {
            crate::diagnostics::error("ssh", format!("{host}: {err}"));
            return Err(err);
        }
    };

    // Try the modern host-key algorithms first. Only when the server offers
    // nothing but legacy host keys do we drop to a single legacy retry, so a
    // modern server never sees the weak ssh-rsa algorithm advertised.
    let buffered = match classify_host_key_trial(&spawned.output) {
        Trial::Proceed(prefix) => prefix,
        Trial::Legacy => {
            if !legacy_retry {
                let _ = spawned.child.kill();
                let _ = spawned.child.wait();
                return Err(
                    "The server offers only legacy host keys, which this device's host key policy does not allow."
                        .into(),
                );
            }
            crate::diagnostics::info_message(
                "ssh",
                format!("{host}: server offers only legacy host keys; retrying once with ssh-rsa"),
            );
            let _ = spawned.child.kill();
            let _ = spawned.child.wait();
            drop(spawned);
            let (command, askpass) = build(true)?;
            spawned = spawn_pty(command, size, askpass)?;
            Vec::new()
        }
    };

    {
        let sessions = state.0.lock().map_err(|err| err.to_string())?;
        if sessions.len() >= 16 {
            let _ = spawned.child.kill();
            return Err("Close an open session before starting another.".into());
        }
    }

    let Spawned {
        master,
        writer,
        child,
        output: chunks,
        askpass,
    } = spawned;
    let id = Uuid::new_v4();
    crate::diagnostics::debug(
        "ssh",
        format!(
            "session {} on {host}: verbose debug stream {}",
            &id.simple().to_string()[..8],
            if verbose { "on" } else { "off" }
        ),
    );
    let log = SessionLog::default();
    let transcript: SessionTranscript = Arc::new(Mutex::new(Transcript::new()));
    let server_banner: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let killer = child.clone_killer();
    let writer = Arc::new(Mutex::new(writer));
    {
        let mut sessions = state.0.lock().map_err(|err| err.to_string())?;
        sessions.insert(
            id,
            Session {
                kind,
                master: Some(master),
                writer: writer.clone(),
                stop: SessionStop::Process(killer),
                log: log.clone(),
                transcript: transcript.clone(),
                host: host.clone(),
                telnet: None,
                server_banner: server_banner.clone(),
                _askpass: askpass,
                profile_id,
                agent_share: AgentShare::default(),
            },
        );
    }
    if kind == SessionKind::Ssh {
        if agent_session {
            crate::agent_connection::session_started_agent(id);
        } else {
            crate::agent_connection::session_started(id);
        }
    }
    crate::diagnostics::info_message(
        "ssh",
        format!("Session {} opened to {host}", &id.simple().to_string()[..8]),
    );

    let pump_state = state.clone();
    let pump_log = log.clone();
    let pump_transcript = transcript.clone();
    let pump_host = host.clone();
    let pump_banner = server_banner.clone();
    let pump_auth = auth.clone();
    let sink = output.clone();
    let pump = thread::Builder::new()
        .name("ssh-output".into())
        .spawn(move || {
            let mut stream = DebugStream::new(verbose);
            let mut forward = |bytes: &[u8]| {
                let (visible, ciphers) = stream.feed_events(bytes);
                if stream.authenticated()
                    && let Some(auth) = &pump_auth
                {
                    auth.succeed();
                }
                if let Some(software) = stream.peek_server_software()
                    && let Ok(mut banner) = pump_banner.lock()
                    && banner.is_none()
                {
                    *banner = Some(software.to_owned());
                }
                for cipher in ciphers {
                    crate::diagnostics::info_message(
                        "ssh",
                        format!(
                            "{}: kex {}, host key {}, cipher {} / {}",
                            pump_host,
                            cipher.kex,
                            cipher.host_key,
                            cipher.client_to_server,
                            cipher.server_to_client
                        ),
                    );
                    let _ = sink.send(SessionEvent::Cipher {
                        cipher,
                        software: stream.take_server_software(),
                    });
                }
                if !visible.is_empty() && !send_output(&sink, &pump_log, &pump_transcript, &visible)
                {
                    let _ = pump_state.close(id);
                    return false;
                }
                true
            };
            if !buffered.is_empty() && !forward(&buffered) {
                return;
            }
            while let Ok(Chunk::Data(bytes)) = chunks.recv() {
                if !forward(&bytes) {
                    break;
                }
            }
        });
    let pump = match pump {
        Ok(pump) => pump,
        Err(err) => {
            let _ = state.close(id);
            state.remove(id);
            return Err(format!("Could not start reading the terminal: {err}"));
        }
    };

    let waiter_state = state.clone();
    let waiter_auth = auth;
    let waiter = thread::Builder::new()
        .name("ssh-exit".into())
        .spawn(move || {
            let mut child = child;
            let status = match child.wait() {
                Ok(exit) => exit.to_string(),
                Err(err) => format!("Could not read SSH exit status: {err}"),
            };
            if let Some(auth) = &waiter_auth {
                auth.fail("the connection ended before authentication completed");
            }
            // ConPTY can keep its output pipe open until the master closes.
            waiter_state.remove(id);
            let _ = pump.join();
            crate::diagnostics::info_message(
                "ssh",
                format!(
                    "Session {} closed after {host} exited ({status})",
                    &id.simple().to_string()[..8]
                ),
            );
            let _ = output.send(SessionEvent::Exit { status });
        });
    if let Err(err) = waiter {
        let _ = state.close(id);
        state.remove(id);
        return Err(format!("Could not monitor the SSH process: {err}"));
    }
    Ok(id)
}

/// OpenSSH writes its key exchange to the terminal in verbose mode; those
/// lines are hidden from the operator, and the negotiated algorithms are read
/// back out of them.
const DEBUG_PREFIX: &[u8] = b"debug1: ";
const CIPHER_SCAN_LIMIT: usize = 64 * 1024;

struct DebugStream {
    verbose: bool,
    pending: Vec<u8>,
    /// Kept empty: parsing is incremental so no unbounded scan buffer is held.
    raw: Vec<u8>,
    tracker: CipherTracker,
    queued_ciphers: Vec<CipherInfo>,
    server_software: Option<String>,
    /// Survives `take_server_software()` so later chunks are not rescanned for
    /// a banner after the value has been handed to the session.
    software_done: bool,
    /// OpenSSH reported that user authentication succeeded.
    authenticated: bool,
}

fn is_authentication_success_line(line: &str) -> bool {
    let line = line.trim_end_matches(['\r', '\n']);
    line.starts_with("debug1: Authentication succeeded")
        || line.starts_with("debug1: Authenticated to ")
        || line.starts_with("Authenticated to ")
}

impl DebugStream {
    fn new(verbose: bool) -> Self {
        Self {
            verbose,
            pending: Vec::new(),
            raw: Vec::new(),
            tracker: CipherTracker::new(),
            queued_ciphers: Vec::new(),
            server_software: None,
            software_done: !verbose,
            authenticated: false,
        }
    }

    fn authenticated(&self) -> bool {
        self.authenticated
    }

    fn take_server_software(&mut self) -> Option<String> {
        self.server_software.take()
    }

    fn peek_server_software(&self) -> Option<&str> {
        self.server_software.as_deref()
    }

    /// Feed one chunk of terminal output. Returns the bytes the operator should
    /// see and the completed key exchanges in this chunk (one per negotiation,
    /// including identical rekeys).
    fn feed_events(&mut self, bytes: &[u8]) -> (Vec<u8>, Vec<CipherInfo>) {
        if !self.verbose {
            if !self.raw.is_empty() {
                self.raw.clear();
            }
            return (bytes.to_vec(), Vec::new());
        }
        let mut out = Vec::with_capacity(bytes.len());
        let mut ciphers = Vec::new();
        for &byte in bytes {
            self.pending.push(byte);
            if byte == b'\n' {
                if self.pending.starts_with(DEBUG_PREFIX) {
                    let text = String::from_utf8_lossy(&self.pending);
                    if is_authentication_success_line(&text) {
                        self.authenticated = true;
                    }
                    if !self.software_done
                        && let Some(software) =
                            crate::agent_identity::server_software_from_debug(&text)
                    {
                        self.server_software = Some(software);
                        self.software_done = true;
                    }
                    if let Some(cipher) = self.tracker.observe_line(&text) {
                        self.software_done = true;
                        ciphers.push(cipher);
                    }
                } else {
                    out.extend_from_slice(&self.pending);
                }
                self.pending.clear();
            } else if !DEBUG_PREFIX.starts_with(&self.pending)
                && !self.pending.starts_with(DEBUG_PREFIX)
            {
                out.append(&mut self.pending);
            } else if self.pending.len() > CIPHER_SCAN_LIMIT {
                // A line that starts like verbose output but never ends still
                // has to be bounded; release it to the terminal once it is too
                // long to be one of OpenSSH's own debug lines.
                out.append(&mut self.pending);
            }
        }
        if !self.raw.is_empty() {
            self.raw.clear();
        }
        (out, ciphers)
    }

    /// Compatibility wrapper for one-event callers. Additional ciphers from
    /// the same chunk are returned by subsequent `feed` calls.
    fn feed(&mut self, bytes: &[u8]) -> (Vec<u8>, Option<CipherInfo>) {
        let (visible, ciphers) = self.feed_events(bytes);
        self.queued_ciphers.extend(ciphers);
        let cipher = if self.queued_ciphers.is_empty() {
            None
        } else {
            Some(self.queued_ciphers.remove(0))
        };
        (visible, cipher)
    }
}

fn send_output(
    channel: &Channel<SessionEvent>,
    log: &SessionLog,
    transcript: &SessionTranscript,
    bytes: &[u8],
) -> bool {
    if let Ok(mut transcript) = transcript.lock() {
        transcript.push(bytes);
    }
    if let Err(message) = log_output(log, bytes) {
        crate::diagnostics::warn("ssh", format!("Session transcript: {message}"));
        let _ = channel.send(SessionEvent::LogError { message });
    }
    channel
        .send(SessionEvent::Output {
            data: STANDARD.encode(bytes),
        })
        .is_ok()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SerialOptions {
    port: String,
    baud: u32,
    data_bits: u8,
    stop_bits: u8,
    parity: String,
    flow: String,
}

impl SerialOptions {
    fn open(&self) -> Result<SerialPort, String> {
        let port = self.port.trim();
        if !valid_serial_port(port) || !(50..=4_000_000).contains(&self.baud) {
            return Err("Enter a serial device and a supported baud rate.".into());
        }
        let data = match self.data_bits {
            5 => CharSize::Bits5,
            6 => CharSize::Bits6,
            7 => CharSize::Bits7,
            8 => CharSize::Bits8,
            _ => return Err("Data bits must be between 5 and 8.".into()),
        };
        let stop = match self.stop_bits {
            1 => StopBits::One,
            2 => StopBits::Two,
            _ => return Err("Select one or two stop bits.".into()),
        };
        let parity = match &*self.parity {
            "none" => Parity::None,
            "odd" => Parity::Odd,
            "even" => Parity::Even,
            _ => return Err("Select a serial parity setting.".into()),
        };
        let flow = match &*self.flow {
            "none" => FlowControl::None,
            "software" => FlowControl::XonXoff,
            "hardware" => FlowControl::RtsCts,
            _ => return Err("Select a flow control setting.".into()),
        };
        let mut connection = SerialPort::open(port, |mut options: Settings| {
            options.set_raw();
            options.set_baud_rate(self.baud)?;
            options.set_char_size(data);
            options.set_stop_bits(stop);
            options.set_parity(parity);
            options.set_flow_control(flow);
            Ok(options)
        })
        .map_err(|err| format!("Could not open {port}: {err}"))?;
        connection
            .set_read_timeout(Duration::from_millis(100))
            .map_err(|err| err.to_string())?;
        connection
            .set_write_timeout(Duration::from_secs(2))
            .map_err(|err| err.to_string())?;
        crate::diagnostics::debug(
            "ssh",
            format!(
                "serial {port}: {} baud, {} data bits, parity {}, {} stop bits, flow {}",
                self.baud, self.data_bits, self.parity, self.stop_bits, self.flow
            ),
        );
        Ok(connection)
    }
}

fn valid_serial_port(port: &str) -> bool {
    if cfg!(windows) {
        let name = port
            .strip_prefix(r"\\.\")
            .unwrap_or(port)
            .to_ascii_uppercase();
        return name.strip_prefix("COM").is_some_and(|number| {
            number.parse::<u16>().is_ok_and(|value| value > 0)
                && number.bytes().all(|byte| byte.is_ascii_digit())
        });
    }
    [
        "/dev/tty",
        "/dev/cu.",
        "/dev/rfcomm",
        "/dev/pts/",
        "/dev/serial/by-id/",
        "/dev/serial/by-path/",
    ]
    .iter()
    .any(|prefix| {
        port.strip_prefix(prefix).is_some_and(|name| {
            !name.is_empty()
                && name.len() <= 240
                && name != "."
                && name != ".."
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_.:+-".contains(&byte))
        })
    })
}

#[tauri::command]
pub fn list_serial_ports() -> Result<Vec<String>, String> {
    SerialPort::available_ports()
        .map(|ports| {
            ports
                .into_iter()
                .map(|port| port.to_string_lossy().into_owned())
                .filter(|port| valid_serial_port(port))
                .collect()
        })
        .map_err(|err| format!("Could not list serial devices: {err}"))
}

#[tauri::command]
pub fn start_serial_session(
    state: tauri::State<'_, Sessions>,
    options: SerialOptions,
    output: Channel<SessionEvent>,
) -> Result<Uuid, String> {
    let mut sessions = state.0.lock().map_err(|err| err.to_string())?;
    if sessions.len() >= 16 {
        return Err("Close an open session before starting another.".into());
    }
    let port = options.open().map_err(|err| {
        crate::diagnostics::error("ssh", &err);
        err
    })?;
    let host = format!("serial {}", options.port.trim());
    crate::diagnostics::info_message("ssh", format!("Opening {host} at {} baud", options.baud));
    let writer = port.try_clone().map_err(|err| err.to_string())?;
    let cancelled = Arc::new(AtomicBool::new(false));
    let log = SessionLog::default();
    let transcript: SessionTranscript = Arc::new(Mutex::new(Transcript::new()));
    let id = Uuid::new_v4();
    sessions.insert(
        id,
        Session {
            // Serial sessions are not SSH, so the AI agent cannot attach.
            kind: SessionKind::Local,
            master: None,
            writer: Arc::new(Mutex::new(Box::new(writer))),
            stop: SessionStop::Serial(cancelled.clone()),
            log: log.clone(),
            transcript: transcript.clone(),
            host: host.clone(),
            telnet: None,
            server_banner: Arc::new(Mutex::new(None)),
            _askpass: None,
            profile_id: None,
            agent_share: AgentShare::default(),
        },
    );
    drop(sessions);
    crate::diagnostics::info_message(
        "ssh",
        format!("Session {} opened to {host}", &id.simple().to_string()[..8]),
    );

    let worker_host = host;
    let reader_state = state.inner().clone();
    let worker = thread::Builder::new()
        .name("serial-output".into())
        .spawn(move || {
            let mut buffer = [0; 4096];
            let mut status = "Serial connection closed".to_owned();
            while !cancelled.load(Ordering::Relaxed) {
                match port.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(len) => {
                        if !send_output(&output, &log, &transcript, &buffer[..len]) {
                            break;
                        }
                    }
                    Err(err)
                        if matches!(
                            err.kind(),
                            std::io::ErrorKind::TimedOut
                                | std::io::ErrorKind::Interrupted
                                | std::io::ErrorKind::WouldBlock
                        ) => {}
                    Err(err) => {
                        status = format!("Serial connection ended: {err}");
                        crate::diagnostics::debug(
                            "ssh",
                            format!("{worker_host}: {status}"),
                        );
                        break;
                    }
                }
            }
            crate::diagnostics::debug(
                "ssh",
                format!("{worker_host}: serial read loop ended ({status})"),
            );
            drop(port);
            reader_state.remove(id);
            crate::diagnostics::info_message(
                "ssh",
                format!(
                    "Session {} closed after {worker_host} ended ({status})",
                    &id.simple().to_string()[..8]
                ),
            );
            let _ = output.send(SessionEvent::Exit { status });
        });
    if let Err(err) = worker {
        state.remove(id);
        return Err(format!("Could not start the serial reader: {err}"));
    }
    Ok(id)
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkOptions {
    endpoint: Endpoint,
    kind: SessionKind,
}

fn resolve_address(host: &str, port: u16) -> Result<SocketAddr, String> {
    let target = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    target
        .to_socket_addrs()
        .map_err(|err| format!("Could not resolve {host}: {err}"))?
        .next()
        .ok_or_else(|| format!("{host} did not resolve to an address."))
}

/// Open a Telnet or Raw TCP session. These protocols bypass OpenSSH entirely.
#[tauri::command]
pub fn start_network_session(
    state: tauri::State<'_, Sessions>,
    options: NetworkOptions,
    cols: u16,
    rows: u16,
    output: Channel<SessionEvent>,
) -> Result<Uuid, String> {
    terminal_size(cols, rows)?;
    if !matches!(options.kind, SessionKind::Telnet | SessionKind::Raw) {
        return Err("Only Telnet and Raw sessions use the TCP transport.".into());
    }
    let endpoint = options.endpoint.validated()?;
    let port = endpoint.port.unwrap_or(23);
    let term = endpoint
        .terminal
        .term
        .map_or("xterm-256color", |term| term.as_str())
        .to_owned();
    let address = resolve_address(&endpoint.host, port)?;
    crate::diagnostics::debug(
        "ssh",
        format!(
            "{} session {}:{port} resolved to {address}",
            options.kind.label(),
            endpoint.host
        ),
    );
    crate::diagnostics::info_message(
        "ssh",
        format!(
            "Connecting {} session to {}:{port}",
            options.kind.label(),
            endpoint.host
        ),
    );
    let stream = TcpStream::connect_timeout(&address, Duration::from_secs(15)).map_err(|err| {
        let message = format!("Could not connect to {}:{port}: {err}", endpoint.host);
        crate::diagnostics::error("ssh", &message);
        message
    })?;
    let _ = stream.set_nodelay(true);
    crate::diagnostics::debug(
        "ssh",
        format!(
            "{} TCP connected: local {} -> {address}",
            options.kind.label(),
            stream
                .local_addr()
                .map_or_else(|_| "-".to_owned(), |local| local.to_string())
        ),
    );
    let mut reader = stream.try_clone().map_err(|err| err.to_string())?;
    let mut raw_writer = stream.try_clone().map_err(|err| err.to_string())?;

    let codec = matches!(options.kind, SessionKind::Telnet)
        .then(|| Arc::new(Mutex::new(TelnetCodec::new(&term, cols, rows))));
    if let Some(codec) = &codec {
        let opening = codec
            .lock()
            .map_err(|err| err.to_string())?
            .take_responses();
        raw_writer
            .write_all(&opening)
            .map_err(|err| format!("Could not start Telnet negotiation: {err}"))?;
    }

    let mut sessions = state.0.lock().map_err(|err| err.to_string())?;
    if sessions.len() >= 16 {
        return Err("Close an open session before starting another.".into());
    }
    let id = Uuid::new_v4();
    let log = SessionLog::default();
    let transcript: SessionTranscript = Arc::new(Mutex::new(Transcript::new()));
    let host = endpoint.host.clone();
    let writer: Arc<Mutex<Box<dyn Write + Send>>> = Arc::new(Mutex::new(Box::new(raw_writer)));
    sessions.insert(
        id,
        Session {
            kind: options.kind,
            master: None,
            writer: writer.clone(),
            stop: SessionStop::Network(stream),
            log: log.clone(),
            transcript: transcript.clone(),
            host: endpoint.host,
            telnet: codec.clone(),
            server_banner: Arc::new(Mutex::new(None)),
            _askpass: None,
            profile_id: None,
            agent_share: AgentShare::default(),
        },
    );
    drop(sessions);

    crate::diagnostics::info_message(
        "ssh",
        format!(
            "Session {} opened to {host}:{port}",
            &id.simple().to_string()[..8]
        ),
    );
    let worker_host = format!("{host}:{port}");
    let reader_state = state.inner().clone();
    let writer_sink = writer.clone();
    let worker = thread::Builder::new()
        .name("tcp-output".into())
        .spawn(move || {
            let mut buffer = [0; 16 * 1024];
            let mut status = "Connection closed".to_owned();
            loop {
                match reader.read(&mut buffer) {
                    Ok(0) => {
                        crate::diagnostics::debug(
                            "ssh",
                            format!("{worker_host}: peer closed the connection"),
                        );
                        break;
                    }
                    Ok(len) => {
                        let payload = match &codec {
                            Some(codec) => {
                                let (payload, replies) = {
                                    let Ok(mut codec) = codec.lock() else {
                                        break;
                                    };
                                    (codec.feed(&buffer[..len]), codec.take_responses())
                                };
                                if !replies.is_empty() {
                                    let Ok(mut sink) = writer_sink.lock() else {
                                        break;
                                    };
                                    if sink.write_all(&replies).is_err() {
                                        break;
                                    }
                                }
                                payload
                            }
                            None => buffer[..len].to_vec(),
                        };
                        if !payload.is_empty() && !send_output(&output, &log, &transcript, &payload)
                        {
                            break;
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(err) => {
                        status = format!("Connection ended: {err}");
                        crate::diagnostics::debug(
                            "ssh",
                            format!("{worker_host}: {status}"),
                        );
                        break;
                    }
                }
            }
            reader_state.remove(id);
            crate::diagnostics::info_message(
                "ssh",
                format!(
                    "Session {} closed after {worker_host} ended ({status})",
                    &id.simple().to_string()[..8]
                ),
            );
            let _ = output.send(SessionEvent::Exit { status });
        });
    if let Err(err) = worker {
        state.remove(id);
        return Err(format!("Could not start the network reader: {err}"));
    }
    Ok(id)
}

fn log_output(log: &SessionLog, bytes: &[u8]) -> Result<(), String> {
    let mut log = log.lock().map_err(|err| err.to_string())?;
    if let Some(writer) = log.as_mut()
        && let Err(err) = writer.write(bytes)
    {
        *log = None;
        return Err(err);
    }
    Ok(())
}

#[tauri::command]
pub fn set_session_logging(
    app: tauri::AppHandle,
    state: tauri::State<'_, Sessions>,
    id: Uuid,
    enabled: bool,
    settings: Option<LogSettings>,
) -> Result<Option<String>, String> {
    let (log, host) = {
        let sessions = state.0.lock().map_err(|err| err.to_string())?;
        let session = sessions.get(&id).ok_or("This session has ended.")?;
        (session.log.clone(), session.host.clone())
    };
    let mut log = log.lock().map_err(|err| err.to_string())?;
    if !enabled {
        if let Some(writer) = log.as_mut() {
            let _ = writer.flush();
        }
        crate::diagnostics::debug(
            "ssh",
            format!(
                "session {} on {host}: session log stopped",
                &id.simple().to_string()[..8]
            ),
        );
        *log = None;
        return Ok(None);
    }
    if let Some(writer) = log.as_ref() {
        crate::diagnostics::debug(
            "ssh",
            format!(
                "session {} on {host}: session log already recording at {}",
                &id.simple().to_string()[..8],
                writer.path().to_string_lossy()
            ),
        );
        return Ok(Some(writer.path().to_string_lossy().into_owned()));
    }
    let directory = app.path().app_log_dir().map_err(|err| err.to_string())?;
    let settings = settings.unwrap_or_default();
    let writer = LogWriter::open(&directory, id, &host, &settings).map_err(|err| {
        crate::diagnostics::warn("ssh", format!("Session log for {host}: {err}"));
        err
    })?;
    let path = writer.path().to_string_lossy().into_owned();
    crate::diagnostics::debug(
        "ssh",
        format!(
            "session {} on {host}: started session log (mode {}, timestamp {}, midnight rollover {}, unique name {}, append {}, start on connect {}, filename template {}) at {path}",
            &id.simple().to_string()[..8],
            match settings.mode {
                crate::logging::LogMode::Raw => "raw",
                crate::logging::LogMode::Screen => "screen",
            },
            settings.timestamp,
            settings.midnight_rollover,
            settings.unique_name,
            settings.append,
            settings.start_on_connect,
            if settings.filename.is_empty() { "default" } else { "custom" },
        ),
    );
    crate::diagnostics::info_message(
        "ssh",
        format!("Recording the {host} session transcript to {path}"),
    );
    *log = Some(writer);
    Ok(Some(path))
}

/// The in-app confirmation shown when OpenSSH asks to trust a new host key.
/// Shared by terminal sessions and the file transfer channel so both use the
/// same wording and diagnostics.
pub(crate) fn host_key_confirmation(
    app: tauri::AppHandle,
    host: String,
    target: &'static str,
) -> HostKeyConfirmation {
    Arc::new(move |prompt, timeout| {
        use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};

        let (respond, response) = std::sync::mpsc::channel();
        app.dialog()
            .message(format!(
                "Verify the fingerprint against a trusted source before accepting.\n\n{}",
                prompt.trim_end()
            ))
            .title(format!("Verify SSH host key for {host}"))
            .kind(MessageDialogKind::Warning)
            .buttons(MessageDialogButtons::OkCancelCustom(
                "Trust host key".into(),
                "Cancel".into(),
            ))
            .show(move |accepted| {
                let _ = respond.send(accepted);
            });
        let accepted = response.recv_timeout(timeout).unwrap_or(false);
        crate::diagnostics::info_message(
            target,
            format!(
                "Host key prompt for {host}: {}",
                if accepted { "accepted" } else { "declined" }
            ),
        );
        accepted
    })
}

#[tauri::command]
pub async fn write_session(
    state: tauri::State<'_, Sessions>,
    id: Uuid,
    bytes: Vec<u8>,
) -> Result<(), String> {
    if bytes.len() > 16 * 1024 {
        return Err("Terminal input is too large.".into());
    }
    if crate::diagnostics::debug_enabled() {
        crate::diagnostics::debug(
            "ssh",
            format!(
                "session {}: received {} input byte(s)",
                &id.simple().to_string()[..8],
                bytes.len()
            ),
        );
    }
    let writer = state
        .0
        .lock()
        .map_err(|err| err.to_string())?
        .get(&id)
        .ok_or("This SSH session has ended.")?
        .writer
        .clone();
    tauri::async_runtime::spawn_blocking(move || {
        writer
            .lock()
            .map_err(|err| err.to_string())?
            .write_all(&bytes)
            .map_err(|err| format!("Could not send terminal input: {err}"))
    })
    .await
    .map_err(|err| err.to_string())?
}

/// Write raw bytes to an active session's writer. Callers run this on a
/// blocking thread so slow terminals or serial ports never stall the async
/// runtime.
pub(crate) fn write_session_bytes(state: &Sessions, id: Uuid, bytes: &[u8]) -> Result<(), String> {
    let writer = state
        .0
        .lock()
        .map_err(|err| err.to_string())?
        .get(&id)
        .ok_or("This session has ended.")?
        .writer
        .clone();
    writer
        .lock()
        .map_err(|err| err.to_string())?
        .write_all(bytes)
        .map_err(|err| format!("Could not send terminal input: {err}"))
}

#[tauri::command]
pub fn resize_session(
    state: tauri::State<'_, Sessions>,
    id: Uuid,
    cols: u16,
    rows: u16,
) -> Result<(), String> {
    let size = terminal_size(cols, rows)?;
    let sessions = state.0.lock().map_err(|err| err.to_string())?;
    let Some(session) = sessions.get(&id) else {
        return Ok(());
    };
    crate::diagnostics::debug(
        "ssh",
        format!("session {}: resize to {cols}x{rows}", &id.simple().to_string()[..8]),
    );
    if let Some(master) = &session.master {
        master.resize(size).map_err(|err| err.to_string())?;
    }
    if let Some(codec) = &session.telnet {
        let frame = codec
            .lock()
            .map_err(|err| err.to_string())?
            .resize(cols, rows);
        if !frame.is_empty() {
            session
                .writer
                .lock()
                .map_err(|err| err.to_string())?
                .write_all(&frame)
                .map_err(|err| format!("Could not resize the Telnet window: {err}"))?;
        }
    }
    Ok(())
}

#[tauri::command]
pub fn close_session(state: tauri::State<'_, Sessions>, id: Uuid) -> Result<(), String> {
    let short = &id.simple().to_string()[..8];
    match state.close(id) {
        Ok(()) => {
            crate::agent_connection::session_ended(id);
            crate::diagnostics::info_message(
                "ssh",
                format!("Session {short} closed by the operator"),
            );
            Ok(())
        }
        Err(err) => {
            crate::diagnostics::warn("ssh", format!("Session {short}: {err}"));
            Err(err)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_saved_terminal_overrides_and_sets_the_ssh_term() {
        let mut endpoint: Endpoint = serde_json::from_value(serde_json::json!({
            "host": "router", "username": "operator", "port": null
        }))
        .unwrap();
        assert_eq!(
            endpoint.command(SessionKind::Ssh).get_env("TERM").unwrap(),
            "xterm-256color"
        );
        endpoint.terminal = serde_json::from_value(serde_json::json!({
            "theme": "light", "fontSize": 18, "scrollback": 128000, "columns": 132, "rows": 32,
            "cursor": "block", "term": "vt100", "fontFamily": "JetBrains Mono", "fontWeight": 500,
            "fontWeightBold": 800, "lineHeight": 1.4, "letterSpacing": 0.5, "padding": 8,
            "cursorBlink": false, "cursorWidth": 3, "cursorInactive": "outline",
            "minimumContrastRatio": 4.5
        }))
        .unwrap();
        assert!(endpoint.clone().validated().is_ok());
        assert_eq!(
            endpoint.command(SessionKind::Ssh).get_env("TERM").unwrap(),
            "vt100"
        );
        assert_eq!(
            endpoint.command(SessionKind::Sftp).get_env("TERM").unwrap(),
            "xterm-256color"
        );
        endpoint.terminal.columns = Some(1001);
        assert!(endpoint.validated().is_err());
        let mut weights = serde_json::from_value::<TerminalPreferences>(serde_json::json!({
            "fontWeight": 50
        }))
        .unwrap();
        assert!(weights.validate().is_err());
        weights = serde_json::from_value(serde_json::json!({
            "lineHeight": 2.5
        }))
        .unwrap();
        assert!(weights.validate().is_err());
        let mut font = serde_json::from_value::<TerminalPreferences>(serde_json::json!({
            "fontFamily": "bad\nfamily"
        }))
        .unwrap();
        assert!(font.validate().is_err());
        font = serde_json::from_value(serde_json::json!({
            "minimumContrastRatio": 9.0
        }))
        .unwrap();
        assert!(font.validate().is_err());
    }

    #[test]
    fn sftp_uses_its_own_port_flag_and_ipv6_destination_syntax() {
        let endpoint = Endpoint {
            host: "[fe80::1%eth0]".into(),
            username: "operator".into(),
            port: Some(2222),
            terminal: TerminalPreferences::default(),
            logon: LogonActions::default(),
            logging: LogSettings::default(),
            credential_id: None,
            options: SshOptions {
                identity_file: "/keys/my key".into(),
                certificate_file: "/keys/my certificate.pub".into(),
                jump_host: "lab-gateway".into(),
                socks_port: Some(1080),
                forward_x11: true,
                ..SshOptions::default()
            },
        }
        .validated()
        .unwrap();
        let command = endpoint.command(SessionKind::Sftp);
        let argv = command.get_argv();
        assert_eq!(argv[0], executable("sftp").as_str());
        assert!(argv.ends_with(&[
            "-P".into(),
            "2222".into(),
            "-o".into(),
            "User=operator".into(),
            "--".into(),
            "[fe80::1%eth0]".into()
        ]));
        assert!(argv.iter().any(|arg| arg == "/keys/my key"));
        assert!(
            argv.iter()
                .any(|arg| arg == "CertificateFile=\"/keys/my certificate.pub\"")
        );
        assert!(
            !argv
                .iter()
                .any(|arg| arg == "-tt" || arg == "-X" || arg == "-D")
        );
    }

    #[test]
    fn accepts_console_devices_and_rejects_non_device_paths() {
        if cfg!(windows) {
            assert!(valid_serial_port("COM3"));
            assert!(valid_serial_port(r"\\.\COM20"));
            assert!(!valid_serial_port("COM0"));
        } else {
            assert!(valid_serial_port("/dev/ttyUSB0"));
            assert!(valid_serial_port("/dev/serial/by-id/usb-a:b"));
            assert!(!valid_serial_port("/dev/serial/by-id/../ttyUSB0"));
        }
        assert!(!valid_serial_port("general.txt"));
    }

    #[test]
    fn transfer_command_uses_the_sftp_subsystem_over_ssh() {
        let endpoint: Endpoint = serde_json::from_value::<Endpoint>(serde_json::json!({
            "host": "router", "username": "operator", "port": 2222
        }))
        .unwrap()
        .validated()
        .unwrap();
        let collect = |command: std::process::Command| {
            let envs = command
                .get_envs()
                .map(|(key, value)| {
                    (
                        key.to_string_lossy().into_owned(),
                        value.map(|value| value.to_string_lossy().into_owned()),
                    )
                })
                .collect::<HashMap<_, _>>();
            (
                command.get_program().to_string_lossy().into_owned(),
                command
                    .get_args()
                    .map(|arg| arg.to_string_lossy().into_owned())
                    .collect::<Vec<_>>(),
                envs,
            )
        };
        let (program, args, manual_env) =
            collect(endpoint.transfer_command(false, false, None, None));
        assert_eq!(program, executable("ssh"));
        assert!(!args.iter().any(|arg| arg == "BatchMode=yes"));
        assert_eq!(
            manual_env
                .get("SSH_ASKPASS_REQUIRE")
                .and_then(Option::as_deref),
            Some("force"),
            "manual transfers must route prompts through askpass instead of stdin"
        );
        assert!(args.iter().any(|arg| arg == "-p"));
        assert!(
            !args
                .iter()
                .any(|arg| arg == "-tt" || arg == "-v" || arg == "-sftp")
        );
        let marker = args.iter().position(|arg| arg == "--").unwrap();
        let port = args.iter().position(|arg| arg == "-p").unwrap();
        assert_eq!(args[port + 1], "2222");
        assert_eq!(args[marker - 1], "User=operator");
        assert_eq!(args[marker + 1], "router");
        assert_eq!(args[marker + 2], "sftp");
        assert!(args.contains(&"-s".to_string()));

        let (_, vault_args, vault_env) =
            collect(endpoint.transfer_command(
                true,
                true,
                Some("mlkem768x25519-sha256"),
                None,
            ));
        for expected in [
            "StrictHostKeyChecking=ask",
            "PasswordAuthentication=yes",
            "KbdInteractiveAuthentication=yes",
            "PreferredAuthentications=password,keyboard-interactive",
            "PubkeyAuthentication=no",
            "BatchMode=no",
            "ProxyJump=none",
            "HostKeyAlgorithms=+ssh-rsa",
            "KexAlgorithms=mlkem768x25519-sha256",
        ] {
            assert!(
                vault_args.iter().any(|arg| arg == expected),
                "missing {expected}"
            );
        }
        assert!(!vault_args.iter().any(|arg| arg == "BatchMode=yes"));
        assert_eq!(
            vault_env
                .get("SSH_ASKPASS_REQUIRE")
                .and_then(Option::as_deref),
            Some("never")
        );
    }

    #[test]
    fn accepts_aliases_and_ipv6_as_literal_destinations() {
        let endpoint = Endpoint {
            host: " [2001:db8::2] ".into(),
            username: " netops ".into(),
            port: Some(2222),
            options: SshOptions::default(),
            terminal: TerminalPreferences::default(),
            logon: LogonActions::default(),
            logging: LogSettings::default(),
            credential_id: None,
        }
        .validated()
        .unwrap();
        assert_eq!(endpoint.host, "2001:db8::2");
        let command = endpoint.command(SessionKind::Ssh);
        let args = command.get_argv();
        assert!(args.ends_with(&[
            "-p".into(),
            "2222".into(),
            "-o".into(),
            "User=netops".into(),
            "--".into(),
            "2001:db8::2".into()
        ]));

        let alias = Endpoint {
            host: "branch-fw".into(),
            username: "".into(),
            options: SshOptions::default(),
            terminal: TerminalPreferences::default(),
            logon: LogonActions::default(),
            logging: LogSettings::default(),
            credential_id: None,
            port: None,
        }
        .validated()
        .unwrap();
        let command = alias.command(SessionKind::Ssh);
        let args = command.get_argv();
        assert!(args.ends_with(&["--".into(), "branch-fw".into()]));
        assert!(
            !args
                .iter()
                .any(|arg| arg == "-p" || arg.to_string_lossy().starts_with("User="))
        );
    }

    #[test]
    fn rejects_invalid_destinations_and_options() {
        for host in [
            "",
            "-F",
            "user@router",
            "host name",
            "ssh://host",
            "host\n-a",
        ] {
            assert!(
                Endpoint {
                    host: host.into(),
                    username: "".into(),
                    options: SshOptions::default(),
                    terminal: TerminalPreferences::default(),
                    logon: LogonActions::default(),
                    logging: LogSettings::default(),
                    credential_id: None,
                    port: None
                }
                .validated()
                .is_err()
            );
        }
        assert!(
            Endpoint {
                host: "router".into(),
                username: "-f".into(),
                options: SshOptions::default(),
                terminal: TerminalPreferences::default(),
                logon: LogonActions::default(),
                logging: LogSettings::default(),
                credential_id: None,
                port: Some(22)
            }
            .validated()
            .is_err()
        );
        assert!(
            Endpoint {
                host: "router".into(),
                username: "".into(),
                options: SshOptions::default(),
                terminal: TerminalPreferences::default(),
                logon: LogonActions::default(),
                logging: LogSettings::default(),
                credential_id: None,
                port: Some(0)
            }
            .validated()
            .is_err()
        );
    }

    #[test]
    fn applies_every_forward_in_order_and_accepts_a_jump_chain() {
        let endpoint = Endpoint {
            host: "router".into(),
            username: String::new(),
            port: None,
            options: SshOptions {
                jump_host: "edge-fw, lab-gateway".into(),
                forwards: vec![
                    TcpForward {
                        direction: ForwardDirection::Local,
                        listen_port: 8080,
                        target_host: "10.0.0.5".into(),
                        target_port: 80,
                    },
                    TcpForward {
                        direction: ForwardDirection::Remote,
                        listen_port: 9000,
                        target_host: "fe80::1".into(),
                        target_port: 443,
                    },
                ],
                ..SshOptions::default()
            },
            terminal: TerminalPreferences::default(),
            logon: LogonActions::default(),
            logging: LogSettings::default(),
            credential_id: None,
        }
        .validated()
        .unwrap();
        let command = endpoint.command(SessionKind::Ssh);
        let argv = command
            .get_argv()
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        assert!(argv.iter().any(|arg| arg == "-J"));
        let jump = argv.iter().position(|arg| arg == "-J").unwrap();
        assert_eq!(argv[jump + 1], "edge-fw, lab-gateway");
        assert!(argv.contains(&"127.0.0.1:8080:10.0.0.5:80".to_string()));
        assert!(argv.contains(&"127.0.0.1:9000:[fe80::1]:443".to_string()));
        assert_eq!(
            argv.iter().filter(|arg| *arg == "-L").count(),
            1,
            "one local forward expected"
        );
        assert_eq!(argv.iter().filter(|arg| *arg == "-R").count(), 1);
        assert!(argv.contains(&"ExitOnForwardFailure=yes".to_string()));
    }

    #[test]
    fn rejects_malformed_jump_hosts_and_logon_scripts() {
        let mut endpoint = Endpoint {
            host: "router".into(),
            username: String::new(),
            port: None,
            options: SshOptions::default(),
            terminal: TerminalPreferences::default(),
            logon: LogonActions::default(),
            logging: LogSettings::default(),
            credential_id: None,
        };
        endpoint.options.jump_host = "edge-fw,,lab".into();
        assert!(endpoint.clone().validated().is_err());
        endpoint.options.jump_host = "netops@edge-fw".into();
        assert!(endpoint.clone().validated().is_ok());

        endpoint.logon.expect_send = vec![ExpectSend {
            expect: "".into(),
            send: "admin".into(),
            timeout_ms: None,
        }];
        assert!(endpoint.clone().validated().is_err());
        endpoint.logon.expect_send = vec![ExpectSend {
            expect: "Username:".into(),
            send: "admin\r".into(),
            timeout_ms: Some(30_000),
        }];
        assert!(endpoint.clone().validated().is_ok());
        endpoint.logon.expect_send[0].timeout_ms = Some(10);
        assert!(endpoint.clone().validated().is_err());
        endpoint.logon.expect_send[0].timeout_ms = None;
        endpoint.logon.initial_command = "show version\u{7}".into();
        assert!(endpoint.validated().is_err());
    }

    #[test]
    fn telnet_and_raw_sessions_do_not_build_openssh_commands() {
        let endpoint = Endpoint {
            host: "switch".into(),
            username: String::new(),
            port: None,
            options: SshOptions::default(),
            terminal: TerminalPreferences::default(),
            logon: LogonActions::default(),
            logging: LogSettings::default(),
            credential_id: None,
        };
        let hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let panicked =
            std::panic::catch_unwind(move || endpoint.command(SessionKind::Telnet)).is_err();
        std::panic::set_hook(hook);
        assert!(panicked);
        assert_eq!(resolve_address("127.0.0.1", 23).unwrap().port(), 23);
        assert!(resolve_address("256.256.256.256", 23).is_err());
    }

    #[test]
    fn recognizes_legacy_host_key_negotiation_failure() {
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(Chunk::Data(
            b"Unable to negotiate with 75.76.161.233 port 22: no matching host key type found. Their offer: ssh-rsa,ssh-dss\r\n".to_vec(),
        ))
        .unwrap();
        tx.send(Chunk::End).unwrap();
        assert!(matches!(classify_host_key_trial(&rx), Trial::Legacy));
    }

    #[test]
    fn the_trial_ignores_verbose_log_lines() {
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(Chunk::Data(
            b"debug1: Reading configuration data\r\ndebug1: Connecting to router port 22.\r\n"
                .to_vec(),
        ))
        .unwrap();
        tx.send(Chunk::Data(
            b"Unable to negotiate with 10.0.0.1 port 22: no matching host key type found.\r\n"
                .to_vec(),
        ))
        .unwrap();
        tx.send(Chunk::End).unwrap();
        assert!(matches!(classify_host_key_trial(&rx), Trial::Legacy));
    }

    #[test]
    fn a_verbose_banner_still_counts_as_a_live_connection() {
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(Chunk::Data(
            b"debug1: Entering interactive session.\r\nWelcome to the lab switch\r\n".to_vec(),
        ))
        .unwrap();
        match classify_host_key_trial(&rx) {
            Trial::Proceed(prefix) => assert!(prefix.starts_with(b"debug1: ")),
            Trial::Legacy => panic!("verbose output must not look like a host key failure"),
        }
    }

    #[test]
    fn keeps_the_modern_attempt_on_any_other_first_output() {
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(Chunk::Data(b"Welcome to the lab switch\r\n".to_vec()))
            .unwrap();
        match classify_host_key_trial(&rx) {
            Trial::Proceed(prefix) => assert_eq!(prefix, b"Welcome to the lab switch\r\n"),
            Trial::Legacy => panic!("a clean banner must not trigger a legacy retry"),
        }
    }

    #[test]
    fn legacy_algorithms_are_only_added_for_the_retry_command() {
        let endpoint: Endpoint = serde_json::from_value::<Endpoint>(serde_json::json!({
            "host": "router", "username": "operator", "port": null
        }))
        .unwrap()
        .validated()
        .unwrap();
        let offers_legacy = |legacy: bool| {
            endpoint
                .command_with_vault(SessionKind::Ssh, false, legacy, None, None)
                .get_argv()
                .iter()
                .any(|arg| arg.to_string_lossy().contains("HostKeyAlgorithms=+ssh-rsa"))
        };
        assert!(
            !offers_legacy(false),
            "the first attempt must stay modern-only"
        );
        assert!(
            offers_legacy(true),
            "the retry must offer the legacy algorithms"
        );
    }

    #[test]
    fn ssh_sessions_ask_openssh_for_the_key_exchange_log() {
        let endpoint: Endpoint = serde_json::from_value::<Endpoint>(serde_json::json!({
            "host": "router", "username": "operator", "port": null
        }))
        .unwrap()
        .validated()
        .unwrap();
        let argv = endpoint
            .command_with_vault(SessionKind::Ssh, false, false, None, None)
            .get_argv()
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect::<std::vec::Vec<String>>();
        assert_eq!(argv.get(1).map(String::as_str), Some("-tt"));
        assert_eq!(argv.get(2).map(String::as_str), Some("-v"));
        assert!(
            !argv.iter().any(|arg| arg == "-E"),
            "debug output stays on the terminal so prompts and errors keep working"
        );
        let destination = argv.iter().position(|arg| arg == "router");
        assert!(destination > argv.iter().position(|arg| arg == "-v"));
    }

    #[test]
    fn cipher_events_serialize_for_the_workspace() {
        let event = SessionEvent::Cipher {
            cipher: CipherInfo {
                client_to_server: "aes256-ctr".into(),
                server_to_client: "aes256-ctr".into(),
                client_mac: "hmac-sha2-256".into(),
                server_mac: "hmac-sha2-256".into(),
                kex: "curve25519-sha256".into(),
                host_key: "ssh-ed25519".into(),
                post_quantum: true,
                post_quantum_host_key: false,
                weak: false,
            },
            software: Some("ExampleSSH_9.9".into()),
        };
        let value = serde_json::to_value(event).unwrap();
        assert_eq!(value["type"], "cipher");
        assert_eq!(value["cipher"]["clientToServer"], "aes256-ctr");
        assert_eq!(value["cipher"]["serverMac"], "hmac-sha2-256");
        assert_eq!(value["cipher"]["hostKey"], "ssh-ed25519");
        assert_eq!(value["cipher"]["weak"], false);
        assert_eq!(value["cipher"]["postQuantum"], true);
        assert_eq!(value["cipher"]["postQuantumHostKey"], false);
        assert_eq!(value["software"], "ExampleSSH_9.9");
    }

    #[test]
    fn cipher_events_omit_software_when_the_banner_is_unknown() {
        let event = SessionEvent::Cipher {
            cipher: CipherInfo::default(),
            software: None,
        };
        let value = serde_json::to_value(event).unwrap();
        assert_eq!(value["type"], "cipher");
        assert!(value.get("software").is_none());
    }

    #[test]
    fn hides_debug_lines_and_keeps_prompts() {
        let mut stream = DebugStream::new(true);
        let (visible, cipher) =
            stream.feed(b"debug1: Reading configuration data\r\nWelcome\r\nlogin as: ");
        assert_eq!(visible, b"Welcome\r\nlogin as: ".to_vec());
        assert!(cipher.is_none());
        assert!(!stream.authenticated());
    }

    #[test]
    fn detects_authentication_success_in_verbose_or_plain_output() {
        let mut debug = DebugStream::new(true);
        let (visible, _) = debug.feed(
            b"debug1: kex: algorithm: curve25519-sha256\r\ndebug1: Authentication succeeded (publickey).\r\n",
        );
        assert!(visible.is_empty(), "debug lines stay hidden");
        assert!(debug.authenticated());

        let mut plain = DebugStream::new(true);
        plain.feed(b"debug1: Authenticated to router (via 192.0.2.1:22).\r\n");
        assert!(plain.authenticated());

        let mut local = DebugStream::new(false);
        local.feed(b"debug1: Authentication succeeded (publickey).\r\n");
        assert!(
            !local.authenticated(),
            "only verbose SSH sessions use the debug signal"
        );
    }

    #[test]
    fn reassembles_a_debug_line_split_across_chunks() {
        let mut stream = DebugStream::new(true);
        assert!(stream.feed(b"deb").0.is_empty(), "a prefix is held back");
        let (visible, _) = stream.feed(b"ug1: ConnectTimeout set\r\nBanner\r\n");
        assert_eq!(visible, b"Banner\r\n".to_vec());
    }

    #[test]
    fn keeps_errors_openssh_does_not_prefix() {
        let mut stream = DebugStream::new(true);
        let (visible, _) = stream.feed(b"Permission denied (publickey).\r\n");
        assert_eq!(visible, b"Permission denied (publickey).\r\n".to_vec());
    }

    #[test]
    fn reads_the_cipher_out_of_the_verbose_output() {
        let mut stream = DebugStream::new(true);
        let log = concat!(
            "debug1: kex: server->client cipher: aes256-ctr MAC: hmac-sha2-256 compression: none\r\n",
            "debug1: kex: client->server cipher: aes256-ctr MAC: hmac-sha2-256 compression: none\r\n",
        );
        let (visible, cipher) = stream.feed(log.as_bytes());
        assert!(visible.is_empty(), "debug lines never reach the terminal");
        let cipher = cipher.expect("the key exchange is readable");
        assert_eq!(cipher.client_to_server, "aes256-ctr");
        assert_eq!(cipher.server_mac, "hmac-sha2-256");
    }

    #[test]
    fn passes_everything_through_for_a_local_shell() {
        let mut stream = DebugStream::new(false);
        let (visible, _) = stream.feed(b"debug1: the user's own output\r\n");
        assert_eq!(visible, b"debug1: the user's own output\r\n".to_vec());
    }

    #[test]
    fn captures_server_software_from_the_verbose_banner() {
        let mut stream = DebugStream::new(true);
        let (visible, cipher) = stream.feed(
            b"debug1: Remote protocol version 2.0, remote software version ExampleSSH_1.0\r\n",
        );
        assert!(visible.is_empty(), "debug lines never reach the terminal");
        assert!(cipher.is_none());
        assert_eq!(
            stream.take_server_software().as_deref(),
            Some("ExampleSSH_1.0")
        );
    }

    #[test]
    fn captures_server_software_split_across_chunks() {
        let mut stream = DebugStream::new(true);
        let first = stream.feed(b"debug1: Remote protocol version 2.0, remote soft");
        assert!(
            first.0.is_empty(),
            "a debug line is held back until it ends"
        );
        assert!(stream.take_server_software().is_none());
        let second = stream.feed(b"ware version ExampleSSH_1.0\r\n");
        assert!(second.0.is_empty());
        assert_eq!(
            stream.take_server_software().as_deref(),
            Some("ExampleSSH_1.0")
        );
    }

    #[test]
    fn taking_server_software_clears_it() {
        let mut stream = DebugStream::new(true);
        let _ = stream.feed(
            b"debug1: Remote protocol version 2.0, remote software version ExampleSSH_1.0\r\n",
        );
        assert_eq!(
            stream.take_server_software().as_deref(),
            Some("ExampleSSH_1.0")
        );
        assert!(stream.take_server_software().is_none());
    }

    #[test]
    fn captures_cipher_and_server_software_from_one_stream() {
        let mut stream = DebugStream::new(true);
        let log = concat!(
            "debug1: Remote protocol version 2.0, remote software version ExampleSSH_1.0\r\n",
            "debug1: kex: server->client cipher: aes256-ctr MAC: hmac-sha2-256 compression: none\r\n",
            "debug1: kex: client->server cipher: aes256-ctr MAC: hmac-sha2-256 compression: none\r\n",
        );
        let (visible, cipher) = stream.feed(log.as_bytes());
        assert!(visible.is_empty());
        let cipher = cipher.expect("the key exchange is readable");
        assert_eq!(cipher.client_to_server, "aes256-ctr");
        assert_eq!(
            stream.take_server_software().as_deref(),
            Some("ExampleSSH_1.0")
        );
    }

    #[test]
    fn software_stays_available_until_the_cipher_event_across_chunks() {
        let mut stream = DebugStream::new(true);
        let _ = stream.feed(
            b"debug1: Remote protocol version 2.0, remote software version ExampleSSH_1.0\r\n",
        );
        // The session peeks to record the banner for the agent without clearing it.
        assert_eq!(stream.peek_server_software(), Some("ExampleSSH_1.0"));
        assert_eq!(stream.peek_server_software(), Some("ExampleSSH_1.0"));

        let log = concat!(
            "debug1: kex: server->client cipher: aes256-ctr MAC: hmac-sha2-256 compression: none\r\n",
            "debug1: kex: client->server cipher: aes256-ctr MAC: hmac-sha2-256 compression: none\r\n",
        );
        let (visible, cipher) = stream.feed(log.as_bytes());
        assert!(visible.is_empty());
        assert!(cipher.is_some());
        assert_eq!(
            stream.take_server_software().as_deref(),
            Some("ExampleSSH_1.0"),
            "the cipher event carries the banner parsed before the key exchange"
        );
    }

    #[test]
    fn taking_server_software_stops_rescanning_later_chunks() {
        let mut stream = DebugStream::new(true);
        let log = concat!(
            "debug1: Remote protocol version 2.0, remote software version ExampleSSH_1.0\r\n",
            "debug1: kex: server->client cipher: aes256-ctr MAC: hmac-sha2-256 compression: none\r\n",
            "debug1: kex: client->server cipher: aes256-ctr MAC: hmac-sha2-256 compression: none\r\n",
        );
        let (visible, cipher) = stream.feed(log.as_bytes());
        assert!(visible.is_empty());
        assert!(cipher.is_some());
        assert_eq!(
            stream.take_server_software().as_deref(),
            Some("ExampleSSH_1.0")
        );
        assert!(stream.raw.is_empty(), "the cipher scan released its buffer");

        let (visible, cipher) = stream
            .feed(b"debug1: Remote protocol version 2.0, remote software version LaterSSH_9.9\r\n");
        assert!(visible.is_empty());
        assert!(cipher.is_none());
        assert!(
            stream.take_server_software().is_none(),
            "later chunks are not rescanned for a banner"
        );
        assert!(stream.raw.is_empty());
    }

    #[test]
    fn cipher_capture_releases_the_raw_buffer_without_a_banner() {
        let mut stream = DebugStream::new(true);
        let log = concat!(
            "debug1: kex: server->client cipher: aes256-ctr MAC: hmac-sha2-256 compression: none\r\n",
            "debug1: kex: client->server cipher: aes256-ctr MAC: hmac-sha2-256 compression: none\r\n",
        );
        let (visible, cipher) = stream.feed(log.as_bytes());
        assert!(visible.is_empty());
        assert!(cipher.is_some());
        assert!(stream.take_server_software().is_none());
        assert!(
            stream.raw.is_empty(),
            "no banner was stored, so the raw buffer is released"
        );

        let (visible, _) = stream
            .feed(b"debug1: Remote protocol version 2.0, remote software version LaterSSH_9.9\r\n");
        assert!(visible.is_empty());
        assert!(
            stream.take_server_software().is_none(),
            "output after the key exchange is never parsed as a banner"
        );
    }

    #[test]
    fn non_verbose_stream_never_captures_server_software() {
        let mut stream = DebugStream::new(false);
        let _ = stream.feed(
            b"debug1: Remote protocol version 2.0, remote software version ExampleSSH_1.0\r\n",
        );
        assert!(stream.take_server_software().is_none());
    }

    #[test]
    fn repeated_identical_rekeys_each_emit_a_cipher() {
        let mut stream = DebugStream::new(true);
        let log = concat!(
            "debug1: kex: algorithm: mlkem768x25519-sha256\r\n",
            "debug1: kex: host key algorithm: ssh-ed25519\r\n",
            "debug1: kex: server->client cipher: aes256-ctr MAC: hmac-sha2-256 compression: none\r\n",
            "debug1: kex: client->server cipher: aes256-ctr MAC: hmac-sha2-256 compression: none\r\n",
        );
        let (visible, first) = stream.feed(log.as_bytes());
        assert!(visible.is_empty());
        assert!(first.is_some());
        let (visible, second) = stream.feed(log.as_bytes());
        assert!(visible.is_empty());
        let second = second.expect("an identical completed rekey emits a fresh cipher");
        assert_eq!(second.client_to_server, "aes256-ctr");
        assert_eq!(second.kex, "mlkem768x25519-sha256");
    }

    #[test]
    fn a_partial_rekey_waits_and_does_not_emit_mixed_algorithms() {
        let mut stream = DebugStream::new(true);
        let old = concat!(
            "debug1: kex: algorithm: curve25519-sha256\r\n",
            "debug1: kex: host key algorithm: ssh-ed25519\r\n",
            "debug1: kex: server->client cipher: aes128-ctr MAC: hmac-sha2-256 compression: none\r\n",
            "debug1: kex: client->server cipher: aes128-ctr MAC: hmac-sha2-256 compression: none\r\n",
        );
        let (visible, first) = stream.feed(old.as_bytes());
        assert!(visible.is_empty());
        assert_eq!(first.unwrap().client_to_server, "aes128-ctr");

        let partial = concat!(
            "debug1: kex: algorithm: mlkem768x25519-sha256\r\n",
            "debug1: kex: host key algorithm: ssh-ed25519\r\n",
            "debug1: kex: server->client cipher: aes256-ctr MAC: hmac-sha2-256 compression: none\r\n",
        );
        let (visible, cipher) = stream.feed(partial.as_bytes());
        assert!(visible.is_empty());
        assert!(cipher.is_none(), "one direction is not a completed negotiation");

        let rest = "debug1: kex: client->server cipher: aes256-ctr MAC: hmac-sha2-256 compression: none\r\n";
        let (visible, cipher) = stream.feed(rest.as_bytes());
        assert!(visible.is_empty());
        let cipher = cipher.expect("the completed rekey emits its own cipher");
        assert_eq!(cipher.client_to_server, "aes256-ctr");
        assert_eq!(cipher.server_to_client, "aes256-ctr");
        assert_eq!(cipher.kex, "mlkem768x25519-sha256");
    }

    #[test]
    fn rekey_debug_lines_split_across_chunks_stay_hidden() {
        let mut stream = DebugStream::new(true);
        let line = "debug1: kex: server->client cipher: aes256-ctr MAC: hmac-sha2-256 compression: none\r\n";
        let (visible, cipher) = stream.feed(&line.as_bytes()[..20]);
        assert!(visible.is_empty());
        assert!(cipher.is_none());
        let (visible, cipher) = stream.feed(&line.as_bytes()[20..]);
        assert!(visible.is_empty());
        assert!(cipher.is_none(), "the second direction has not arrived");
        let line = "debug1: kex: client->server cipher: aes256-ctr MAC: hmac-sha2-256 compression: none\r\n";
        let (visible, cipher) = stream.feed(line.as_bytes());
        assert!(visible.is_empty());
        assert_eq!(cipher.unwrap().client_to_server, "aes256-ctr");
    }

    #[test]
    fn preserves_terminal_text_around_rekeys() {
        let mut stream = DebugStream::new(true);
        let log = concat!(
            "Welcome\r\n",
            "debug1: kex: algorithm: mlkem768x25519-sha256\r\n",
            "debug1: kex: server->client cipher: aes256-ctr MAC: hmac-sha2-256 compression: none\r\n",
            "debug1: kex: client->server cipher: aes256-ctr MAC: hmac-sha2-256 compression: none\r\n",
            "router# ",
            "debug1: kex: algorithm: curve25519-sha256\r\n",
            "debug1: kex: server->client cipher: chacha20-poly1305@openssh.com MAC: <implicit> compression: none\r\n",
            "debug1: kex: client->server cipher: chacha20-poly1305@openssh.com MAC: <implicit> compression: none\r\n",
            "show version\r\n",
        );
        let (visible, ciphers) = stream.feed_events(log.as_bytes());
        assert_eq!(visible, b"Welcome\r\nrouter# show version\r\n".to_vec());
        assert_eq!(ciphers.len(), 2);
        assert_eq!(ciphers[0].client_to_server, "aes256-ctr");
        assert_eq!(
            ciphers[1].client_to_server,
            "chacha20-poly1305@openssh.com"
        );
    }

    #[test]
    fn an_unterminated_debug_line_does_not_grow_memory_without_bound() {
        let mut stream = DebugStream::new(true);
        let mut chunk = b"debug1: ".to_vec();
        chunk.extend(std::iter::repeat_n(b'x', CIPHER_SCAN_LIMIT * 2));
        let (visible, cipher) = stream.feed(&chunk);
        assert!(cipher.is_none());
        assert!(!visible.is_empty(), "excess text is preserved for the terminal");
        assert!(stream.pending.len() <= CIPHER_SCAN_LIMIT);
        assert!(stream.raw.len() <= CIPHER_SCAN_LIMIT);
    }

    #[test]
    fn ssh_and_sftp_require_a_username_instead_of_the_os_default() {
        assert!(needs_ssh_username(SessionKind::Ssh, ""));
        assert!(needs_ssh_username(SessionKind::Sftp, "   "));
        assert!(!needs_ssh_username(SessionKind::Ssh, "netops"));
        assert!(!needs_ssh_username(SessionKind::Local, ""));
        assert!(!needs_ssh_username(SessionKind::Telnet, ""));
    }

    fn post_quantum_capabilities() -> SshCapabilities {
        SshCapabilities {
            version: "10.6p1".into(),
            kex: vec!["mlkem768x25519-sha256".into(), "curve25519-sha256".into()],
            host_key_algorithms: vec!["ssh-ed25519".into()],
            post_quantum_kex: vec!["mlkem768x25519-sha256".into()],
            post_quantum_host_keys: Vec::new(),
        }
    }

    #[test]
    fn key_exchange_defaults_to_the_client_order_for_existing_devices() {
        let options: SshOptions =
            serde_json::from_value(serde_json::json!({ "compression": true })).unwrap();
        assert_eq!(options.key_exchange, KeyExchangePolicy::Default);

        let mut pinned = options;
        pinned.key_exchange = KeyExchangePolicy::PostQuantumOnly;
        let value = serde_json::to_value(&pinned).unwrap();
        assert_eq!(value["keyExchange"], "post-quantum-only");
        let reloaded: SshOptions = serde_json::from_value(value).unwrap();
        assert_eq!(reloaded.key_exchange, KeyExchangePolicy::PostQuantumOnly);
    }

    #[test]
    fn resolves_the_key_exchange_policy_against_the_client() {
        let endpoint: Endpoint = serde_json::from_value::<Endpoint>(serde_json::json!({
            "host": "router", "username": "operator", "port": null
        }))
        .unwrap()
        .validated()
        .unwrap();
        let capabilities = post_quantum_capabilities();
        assert_eq!(
            endpoint.resolve_kex_capabilities(&capabilities).unwrap(),
            None
        );

        let mut preferred = endpoint.clone();
        preferred.options.key_exchange = KeyExchangePolicy::PostQuantum;
        assert_eq!(
            preferred
                .resolve_kex_capabilities(&capabilities)
                .unwrap()
                .as_deref(),
            Some("mlkem768x25519-sha256,curve25519-sha256")
        );

        let mut required = endpoint.clone();
        required.options.key_exchange = KeyExchangePolicy::PostQuantumOnly;
        assert_eq!(
            required
                .resolve_kex_capabilities(&capabilities)
                .unwrap()
                .as_deref(),
            Some("mlkem768x25519-sha256")
        );

        let legacy = SshCapabilities {
            version: "9.5p2".into(),
            kex: vec!["curve25519-sha256".into()],
            host_key_algorithms: Vec::new(),
            post_quantum_kex: Vec::new(),
            post_quantum_host_keys: Vec::new(),
        };
        let error = preferred.resolve_kex_capabilities(&legacy).unwrap_err();
        assert!(error.contains("OpenSSH 9.5p2"), "{error}");
        assert!(error.contains("OpenSSH 9.9"), "{error}");
    }

    #[test]
    fn a_modern_client_disabled_by_target_config_is_not_told_to_upgrade() {
        let mut endpoint: Endpoint = serde_json::from_value::<Endpoint>(serde_json::json!({
            "host": "router", "username": "operator", "port": null
        }))
        .unwrap()
        .validated()
        .unwrap();
        endpoint.options.key_exchange = KeyExchangePolicy::PostQuantumOnly;
        let disabled = SshCapabilities {
            version: "10.0p2".into(),
            kex: vec!["curve25519-sha256".into()],
            host_key_algorithms: vec!["ssh-ed25519".into()],
            post_quantum_kex: Vec::new(),
            post_quantum_host_keys: Vec::new(),
        };
        let error = endpoint.resolve_kex_capabilities(&disabled).unwrap_err();
        assert!(error.contains("OpenSSH 10.0p2"), "{error}");
        assert!(error.contains("KexAlgorithms"), "{error}");
        assert!(!error.contains("9.9"), "{error}");
        assert!(!error.contains("Install OpenSSH"), "{error}");
    }

    #[test]
    fn key_exchange_resolution_probes_the_destination_and_its_effective_options() {
        let endpoint: Endpoint = serde_json::from_value::<Endpoint>(serde_json::json!({
            "host": "router",
            "username": "operator",
            "port": 2222,
            "options": {
                "identityFile": "/keys/id_ed25519",
                "certificateFile": "/keys/id_ed25519-cert.pub",
                "jumpHost": "jump@bastion",
                "keyExchange": "post-quantum"
            }
        }))
        .unwrap()
        .validated()
        .unwrap();
        let probed: std::cell::RefCell<Option<Vec<String>>> = std::cell::RefCell::new(None);
        let resolved = endpoint
            .resolved_kex_using(|args| {
                *probed.borrow_mut() = Some(args.to_vec());
                Some(post_quantum_capabilities())
            })
            .unwrap();
        assert_eq!(
            resolved.as_deref(),
            Some("mlkem768x25519-sha256,curve25519-sha256")
        );
        let args = probed
            .borrow_mut()
            .take()
            .expect("the destination must be probed");
        assert!(
            args.windows(2)
                .any(|pair| pair == ["-i", "/keys/id_ed25519"])
        );
        assert!(
            args.windows(2)
                .any(|pair| { pair == ["-o", "CertificateFile=\"/keys/id_ed25519-cert.pub\"",] })
        );
        assert!(args.windows(2).any(|pair| pair == ["-J", "jump@bastion"]));
        assert!(args.windows(2).any(|pair| pair == ["-p", "2222"]));
        assert!(args.windows(2).any(|pair| pair == ["-o", "User=operator"]));
        assert_eq!(
            &args[args.len() - 2..],
            ["--".to_string(), "router".to_string()]
        );
        assert!(
            !args.iter().any(|arg| arg == "localhost"),
            "the destination probe must not target localhost: {args:?}"
        );
    }

    #[test]
    fn key_exchange_resolution_never_falls_back_to_the_global_client_list() {
        let mut endpoint: Endpoint = serde_json::from_value::<Endpoint>(serde_json::json!({
            "host": "router", "username": "operator", "port": null
        }))
        .unwrap();
        endpoint.options.key_exchange = KeyExchangePolicy::PostQuantum;
        let target_without_pq = SshCapabilities {
            version: "10.0p2".into(),
            kex: vec!["curve25519-sha256".into()],
            host_key_algorithms: Vec::new(),
            post_quantum_kex: Vec::new(),
            post_quantum_host_keys: Vec::new(),
        };
        let error = endpoint
            .resolved_kex_using(|_| Some(target_without_pq))
            .unwrap_err();
        assert!(error.contains("OpenSSH 10.0p2"), "{error}");
        assert!(error.contains("KexAlgorithms"), "{error}");
        assert!(!error.contains("Install OpenSSH 9.9"), "{error}");
    }

    #[test]
    fn key_exchange_resolution_distinguishes_probe_failure_from_disabled_config() {
        let mut endpoint: Endpoint = serde_json::from_value::<Endpoint>(serde_json::json!({
            "host": "router", "username": "operator", "port": null
        }))
        .unwrap();
        endpoint.options.key_exchange = KeyExchangePolicy::PostQuantumOnly;
        let error = endpoint.resolved_kex_using(|_| None).unwrap_err();
        assert!(error.contains("Could not determine"), "{error}");
        assert!(!error.contains("KexAlgorithms"), "{error}");
        assert!(!error.contains("9.9"), "{error}");
        assert!(!error.contains("Install"), "{error}");
    }

    #[test]
    fn key_exchange_resolution_validates_before_probing() {
        let endpoint: Endpoint = serde_json::from_value::<Endpoint>(serde_json::json!({
            "host": "not a host",
            "username": "operator",
            "port": null,
            "options": { "keyExchange": "post-quantum" }
        }))
        .unwrap();
        let probed = std::cell::Cell::new(false);
        let error = endpoint
            .resolved_kex_using(|_| {
                probed.set(true);
                None
            })
            .unwrap_err();
        assert!(!probed.get(), "invalid destination must not be probed");
        assert!(error.contains("hostname"), "{error}");
    }

    #[test]
    fn default_key_exchange_policy_does_not_probe_the_destination() {
        let endpoint: Endpoint = serde_json::from_value::<Endpoint>(serde_json::json!({
            "host": "router", "username": "operator", "port": null
        }))
        .unwrap()
        .validated()
        .unwrap();
        let resolved = endpoint
            .resolved_kex_using(|_| {
                panic!("the default policy must leave the destination probe untouched")
            })
            .unwrap();
        assert_eq!(resolved, None);
    }

    #[test]
    fn the_key_exchange_override_is_only_passed_when_requested() {
        let endpoint: Endpoint = serde_json::from_value::<Endpoint>(serde_json::json!({
            "host": "router", "username": "operator", "port": null
        }))
        .unwrap()
        .validated()
        .unwrap();
        let arguments = |kex: Option<&str>| {
            endpoint
                .command_with_vault(SessionKind::Ssh, false, false, kex, None)
                .get_argv()
                .iter()
                .map(|arg| arg.to_string_lossy().into_owned())
                .collect::<Vec<_>>()
        };
        assert!(
            !arguments(None)
                .iter()
                .any(|arg| arg.starts_with("KexAlgorithms="))
        );
        let pinned = arguments(Some("mlkem768x25519-sha256"));
        let position = pinned
            .iter()
            .position(|arg| arg == "KexAlgorithms=mlkem768x25519-sha256")
            .expect("the override is on the command line");
        assert_eq!(pinned[position - 1], "-o");
    }

    fn mixed_post_quantum_capabilities() -> SshCapabilities {
        SshCapabilities {
            version: "10.0p2".into(),
            kex: vec![
                "sntrup761x25519-sha512".into(),
                "mlkem1024nistp384-sha384".into(),
                "curve25519-sha256".into(),
                "mlkem768x25519-sha256".into(),
                "mlkem768x25519-sha256@openssh.com".into(),
                "something-mlkem-ish".into(),
            ],
            host_key_algorithms: vec!["ssh-ed25519".into()],
            post_quantum_kex: vec![
                "sntrup761x25519-sha512".into(),
                "mlkem1024nistp384-sha384".into(),
                "mlkem768x25519-sha256".into(),
                "mlkem768x25519-sha256@openssh.com".into(),
            ],
            post_quantum_host_keys: Vec::new(),
        }
    }

    #[test]
    fn enterprise_policy_requires_exact_mlkem_for_every_device_key_exchange_policy() {
        let capabilities = mixed_post_quantum_capabilities();
        for device_policy in [
            KeyExchangePolicy::Default,
            KeyExchangePolicy::PostQuantum,
            KeyExchangePolicy::PostQuantumOnly,
        ] {
            let mut endpoint: Endpoint = serde_json::from_value::<Endpoint>(serde_json::json!({
                "host": "router", "username": "operator", "port": null
            }))
            .unwrap();
            endpoint.options.key_exchange = device_policy;
            assert_eq!(
                endpoint
                    .resolve_kex_capabilities_with_policy(
                        &capabilities,
                        SshPolicy::RequireMlKem
                    )
                    .unwrap()
                    .as_deref(),
                Some(
                    "mlkem1024nistp384-sha384,mlkem768x25519-sha256,mlkem768x25519-sha256@openssh.com"
                ),
                "{device_policy:?}"
            );
        }
    }

    #[test]
    fn enterprise_policy_respects_a_narrower_effective_key_exchange_list() {
        let endpoint: Endpoint = serde_json::from_value::<Endpoint>(serde_json::json!({
            "host": "router", "username": "operator", "port": null,
            "options": { "keyExchange": "post-quantum-only" }
        }))
        .unwrap();
        let narrow = SshCapabilities {
            version: "10.0p2".into(),
            kex: vec![
                "sntrup761x25519-sha512".into(),
                "mlkem1024nistp384-sha384".into(),
            ],
            post_quantum_kex: vec![
                "sntrup761x25519-sha512".into(),
                "mlkem1024nistp384-sha384".into(),
            ],
            ..SshCapabilities::default()
        };
        assert_eq!(
            endpoint
                .resolve_kex_capabilities_with_policy(&narrow, SshPolicy::RequireMlKem)
                .unwrap()
                .as_deref(),
            Some("mlkem1024nistp384-sha384")
        );
    }

    #[test]
    fn enterprise_policy_fails_closed_without_a_registered_mlkem_hybrid() {
        let endpoint: Endpoint = serde_json::from_value::<Endpoint>(serde_json::json!({
            "host": "router", "username": "operator", "port": null
        }))
        .unwrap();
        let no_mlkem = SshCapabilities {
            version: "10.0p2".into(),
            kex: vec![
                "sntrup761x25519-sha512".into(),
                "curve25519-sha256".into(),
                "mlkem768x25519-sha256-extra".into(),
            ],
            post_quantum_kex: vec!["sntrup761x25519-sha512".into()],
            ..SshCapabilities::default()
        };
        let error = endpoint
            .resolve_kex_capabilities_with_policy(&no_mlkem, SshPolicy::RequireMlKem)
            .unwrap_err();
        assert!(error.contains("SUNGRAZER_SSH_POLICY=require-mlkem"), "{error}");
        assert!(error.contains("ML-KEM"), "{error}");
        assert!(error.contains("KexAlgorithms"), "{error}");
        assert!(error.contains("OpenSSH 10.0p2"), "{error}");
        assert!(!error.contains("9.9"), "{error}");

        let legacy = SshCapabilities {
            version: "9.5p2".into(),
            kex: vec!["curve25519-sha256".into()],
            ..SshCapabilities::default()
        };
        let error = endpoint
            .resolve_kex_capabilities_with_policy(&legacy, SshPolicy::RequireMlKem)
            .unwrap_err();
        assert!(error.contains("OpenSSH 9.5p2"), "{error}");
        assert!(error.contains("OpenSSH 9.9"), "{error}");
    }

    #[test]
    fn enterprise_policy_probes_even_default_devices_for_ssh_and_sftp_commands() {
        let endpoint: Endpoint = serde_json::from_value::<Endpoint>(serde_json::json!({
            "host": "router", "username": "operator", "port": null
        }))
        .unwrap()
        .validated()
        .unwrap();
        let probed = std::cell::Cell::new(false);
        let kex = endpoint
            .resolved_kex_using_with_policy(SshPolicy::RequireMlKem, |_| {
                probed.set(true);
                Some(mixed_post_quantum_capabilities())
            })
            .unwrap();
        assert!(probed.get(), "the default device policy must still probe");
        let expected =
            "KexAlgorithms=mlkem1024nistp384-sha384,mlkem768x25519-sha256,mlkem768x25519-sha256@openssh.com";
        assert_eq!(
            kex.as_deref(),
            Some(
                "mlkem1024nistp384-sha384,mlkem768x25519-sha256,mlkem768x25519-sha256@openssh.com"
            )
        );

        let ssh = endpoint
            .command_with_vault(SessionKind::Ssh, false, false, kex.as_deref(), None)
            .get_argv()
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        let sftp = endpoint
            .command_with_vault(SessionKind::Sftp, false, false, kex.as_deref(), None)
            .get_argv()
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        let transfer = endpoint.transfer_command(false, false, kex.as_deref(), None);
        let transfer = std::iter::once(transfer.get_program().to_string_lossy().into_owned())
            .chain(
                transfer
                    .get_args()
                    .map(|arg| arg.to_string_lossy().into_owned()),
            )
            .collect::<Vec<_>>();
        for argv in [&ssh, &sftp, &transfer] {
            assert!(argv.iter().any(|arg| arg == expected), "{argv:?}");
            assert!(
                !argv
                    .iter()
                    .any(|arg| arg.contains("sntrup") || arg.contains("curve25519")),
                "{argv:?}"
            );
        }
    }

    #[test]
    fn explicit_key_exchange_bypasses_control_master_for_non_vault_ssh_and_sftp() {
        let endpoint: Endpoint = serde_json::from_value::<Endpoint>(serde_json::json!({
            "host": "router", "username": "operator", "port": null
        }))
        .unwrap()
        .validated()
        .unwrap();
        let session = |kind: SessionKind, kex: Option<&str>| {
            endpoint
                .command_with_vault(kind, false, false, kex, None)
                .get_argv()
                .iter()
                .map(|arg| arg.to_string_lossy().into_owned())
                .collect::<Vec<_>>()
        };
        let transfer = |kex: Option<&str>| {
            let command = endpoint.transfer_command(false, false, kex, None);
            std::iter::once(command.get_program().to_string_lossy().into_owned())
                .chain(
                    command
                        .get_args()
                        .map(|arg| arg.to_string_lossy().into_owned()),
                )
                .collect::<Vec<_>>()
        };

        let explicit = Some("mlkem768x25519-sha256");
        for argv in [
            session(SessionKind::Ssh, explicit),
            session(SessionKind::Sftp, explicit),
            transfer(explicit),
        ] {
            assert!(
                argv.windows(2)
                    .any(|pair| pair == ["-o", "ControlMaster=no"]),
                "{argv:?}"
            );
            assert!(
                argv.windows(2).any(|pair| pair == ["-o", "ControlPath=none"]),
                "{argv:?}"
            );
        }

        for argv in [
            session(SessionKind::Ssh, None),
            session(SessionKind::Sftp, None),
            transfer(None),
        ] {
            assert!(
                !argv.iter().any(|arg| arg == "ControlMaster=no"),
                "the default non-vault connection must keep its defaults: {argv:?}"
            );
            assert!(
                !argv.iter().any(|arg| arg == "ControlPath=none"),
                "the default non-vault connection must keep its defaults: {argv:?}"
            );
        }
    }

    fn session_test_endpoint(credential_id: Option<Uuid>) -> Endpoint {
        serde_json::from_value(serde_json::json!({
            "host": "router",
            "username": "operator",
            "port": null,
            "credentialId": credential_id
        }))
        .unwrap()
    }

    #[test]
    fn one_time_vault_endpoint_with_a_saved_login_is_accepted() {
        let credential_id = Uuid::new_v4();
        let endpoint = session_test_endpoint(Some(credential_id));
        let selected = session_endpoint(true, None, Some(endpoint.clone()), |_| {
            panic!("a one-time vault session must not load a saved profile")
        })
        .unwrap();
        assert_eq!(selected.host, endpoint.host);
        assert_eq!(selected.username, endpoint.username);
        assert_eq!(selected.credential_id, Some(credential_id));
    }

    #[test]
    fn one_time_vault_endpoint_without_a_saved_login_is_rejected() {
        let error = session_endpoint(true, None, Some(session_test_endpoint(None)), |_| {
            panic!("a one-time vault session must not load a saved profile")
        })
        .err()
        .expect("a vault session without a credential must be rejected");
        assert!(error.contains("saved login"), "{error}");
    }

    #[test]
    fn one_time_vault_connection_without_an_endpoint_is_rejected() {
        let error = session_endpoint(true, None, None, |_| {
            panic!("a one-time vault session must not load a saved profile")
        })
        .err()
        .expect("a one-time vault session needs an endpoint");
        assert_eq!(error, "Enter a remote destination.");
    }

    #[test]
    fn saved_profile_vault_connection_uses_the_saved_endpoint() {
        let profile_id = Uuid::new_v4();
        let saved = session_test_endpoint(Some(Uuid::new_v4()));
        let expected = saved.clone();
        let selected = session_endpoint(true, Some(profile_id), None, move |requested| {
            assert_eq!(requested, profile_id);
            Ok(saved)
        })
        .unwrap();
        assert_eq!(selected.host, expected.host);
        assert_eq!(selected.credential_id, expected.credential_id);
    }

    #[test]
    fn non_vault_connection_uses_the_supplied_endpoint_and_ignores_the_profile() {
        let supplied = session_test_endpoint(None);
        let selected =
            session_endpoint(false, Some(Uuid::new_v4()), Some(supplied.clone()), |_| {
                panic!("a non-vault session must not load a saved profile")
            })
            .unwrap();
        assert_eq!(selected.host, supplied.host);
        assert_eq!(selected.credential_id, None);
    }
}

#[cfg(test)]
mod transcript_tests {
    use super::*;

    #[test]
    fn push_tracks_written_oldest_and_ignores_empty_input() {
        let start = Instant::now();
        let mut transcript = Transcript::new();
        assert_eq!(transcript.written(), 0);
        assert_eq!(transcript.oldest(), 0);
        assert_eq!(transcript.last_output(), None);

        transcript.push(b"");
        assert_eq!(transcript.written(), 0);
        assert_eq!(transcript.oldest(), 0);
        assert_eq!(transcript.last_output(), None);

        transcript.push_at(b"abc", start);
        assert_eq!(transcript.written(), 3);
        assert_eq!(transcript.oldest(), 0);
        assert_eq!(transcript.last_output(), Some(start));

        transcript.push_at(b"", start + Duration::from_secs(5));
        assert_eq!(transcript.written(), 3);
        assert_eq!(transcript.last_output(), Some(start));

        transcript.push(b"");
        assert_eq!(transcript.written(), 3);
        assert_eq!(transcript.last_output(), Some(start));
    }

    #[test]
    fn sequence_is_continuous_across_chunks() {
        let start = Instant::now();
        let mut transcript = Transcript::new();
        transcript.push_at(b"hello", start);
        transcript.push_at(b" world", start + Duration::from_millis(10));
        transcript.push_at(b"!", start + Duration::from_millis(20));

        assert_eq!(transcript.written(), 12);
        assert_eq!(transcript.oldest(), 0);

        let whole = transcript.slice_since(0);
        assert_eq!(whole.bytes, b"hello world!".to_vec());
        assert_eq!(whole.start, 0);
        assert_eq!(whole.end, 12);
        assert!(!whole.truncated);

        let middle = transcript.slice_since(5);
        assert_eq!(middle.bytes, b" world!".to_vec());
        assert_eq!(middle.start, 5);
        assert_eq!(middle.end, 12);
        assert!(!middle.truncated);

        let last_chunk = transcript.slice_since(11);
        assert_eq!(last_chunk.bytes, b"!".to_vec());
        assert_eq!(last_chunk.start, 11);
        assert_eq!(last_chunk.end, 12);
        assert!(!last_chunk.truncated);
    }

    #[test]
    fn slice_since_handles_range_boundaries_and_future_marks() {
        let start = Instant::now();
        let mut transcript = Transcript::new();
        transcript.push_at(b"abc", start);
        transcript.push_at(b"def", start + Duration::from_millis(5));

        let at_end = transcript.slice_since(transcript.written());
        assert!(at_end.bytes.is_empty());
        assert_eq!(at_end.start, 6);
        assert_eq!(at_end.end, 6);
        assert!(!at_end.truncated);

        let future = transcript.slice_since(100);
        assert!(future.bytes.is_empty());
        assert_eq!(future.start, 6);
        assert_eq!(future.end, 6);
        assert!(!future.truncated);

        let from_start = transcript.slice_since(0);
        assert_eq!(from_start.start, transcript.oldest());
        assert_eq!(from_start.end, transcript.written());
        assert!(!from_start.truncated);
    }

    #[test]
    fn ring_rollover_keeps_last_capacity_and_marks_truncation() {
        let start = Instant::now();
        let mut transcript = Transcript::new();
        let big: Vec<u8> = (0..(TRANSCRIPT_CAPACITY + 5_000))
            .map(|index| (index % 251) as u8)
            .collect();
        transcript.push_at(&big, start);

        assert_eq!(transcript.written(), big.len() as u64);
        assert_eq!(transcript.oldest(), 5_000);
        let all = transcript.slice_since(0);
        assert!(all.truncated);
        assert_eq!(all.start, 5_000);
        assert_eq!(all.end, big.len() as u64);
        assert_eq!(all.bytes.len(), TRANSCRIPT_CAPACITY);
        assert_eq!(all.bytes.as_slice(), &big[5_000..]);

        let from_oldest = transcript.slice_since(transcript.oldest());
        assert!(!from_oldest.truncated);
        assert_eq!(from_oldest.bytes, all.bytes);

        let before_oldest = transcript.slice_since(transcript.oldest() - 1);
        assert!(before_oldest.truncated);
        assert_eq!(before_oldest.start, transcript.oldest());
        assert_eq!(before_oldest.bytes, all.bytes);

        let at_end = transcript.slice_since(transcript.written());
        assert!(at_end.bytes.is_empty());
        assert_eq!(at_end.start, big.len() as u64);
        assert_eq!(at_end.end, big.len() as u64);
        assert!(!at_end.truncated);
    }

    #[test]
    fn ring_rollover_across_chunks_retains_tail_bytes() {
        let start = Instant::now();
        let mut transcript = Transcript::new();
        transcript.push_at(&vec![b'a'; TRANSCRIPT_CAPACITY], start);
        transcript.push_at(b"bbb", start + Duration::from_millis(1));

        assert_eq!(transcript.written(), (TRANSCRIPT_CAPACITY + 3) as u64);
        assert_eq!(transcript.oldest(), 3);
        let all = transcript.slice_since(0);
        assert!(all.truncated);
        assert_eq!(all.start, 3);
        assert_eq!(all.end, (TRANSCRIPT_CAPACITY + 3) as u64);
        assert_eq!(all.bytes.len(), TRANSCRIPT_CAPACITY);
        assert!(
            all.bytes[..TRANSCRIPT_CAPACITY - 3]
                .iter()
                .all(|&b| b == b'a')
        );
        assert_eq!(&all.bytes[TRANSCRIPT_CAPACITY - 3..], b"bbb");

        let from_oldest = transcript.slice_since(3);
        assert!(!from_oldest.truncated);
        assert_eq!(from_oldest.bytes, all.bytes);
    }

    #[test]
    fn idle_tracks_never_output_and_quiet_boundary() {
        let start = Instant::now();
        let quiet = Duration::from_millis(400);
        let mut transcript = Transcript::new();
        assert!(transcript.is_idle(start, quiet));
        assert!(transcript.is_idle(start + Duration::from_secs(60), quiet));

        transcript.push_at(b"x", start);
        assert!(!transcript.is_idle(start + Duration::from_millis(399), quiet));
        assert!(transcript.is_idle(start + Duration::from_millis(400), quiet));
        assert!(transcript.is_idle(start + Duration::from_secs(10), quiet));

        transcript.push_at(b"y", start + Duration::from_millis(1_000));
        assert!(!transcript.is_idle(
            start + Duration::from_millis(1_400) - Duration::from_millis(1),
            quiet
        ));
        assert!(transcript.is_idle(start + Duration::from_millis(1_400), quiet));
    }

    #[test]
    fn terminal_text_strips_csi_and_keeps_text() {
        assert_eq!(
            terminal_text(b"\x1b[31mred\x1b[0m \x1b[2J\x1b[3;5Hdone"),
            "red done"
        );
        assert_eq!(terminal_text(b"\x1b[?25lvisible\x1b[?25h"), "visible");
    }

    #[test]
    fn terminal_text_strips_osc_bel_and_st() {
        assert_eq!(terminal_text(b"\x1b]0;window title\x07after"), "after");
        assert_eq!(
            terminal_text(b"\x1b]8;;https://example.com\x1b\\link\x1b]8;;\x1b\\"),
            "link"
        );
    }

    #[test]
    fn terminal_text_drops_unterminated_and_other_escapes() {
        assert_eq!(terminal_text(b"prompt\x1b[38;5"), "prompt");
        assert_eq!(terminal_text(b"prompt\x1b]0;title"), "prompt");
        assert_eq!(terminal_text(b"a\x1bPfoo"), "a");
        assert_eq!(terminal_text(b"a\x1bP1$r0m\x1b\\b"), "ab");
        assert_eq!(
            terminal_text(b"a\x1bXhidden\x1b\\b\x1b^pm\x1b\\c\x1b_apc\x1b\\d"),
            "abcd"
        );
        assert_eq!(terminal_text(b"\x1b7saved\x1b8restored"), "savedrestored");
        assert_eq!(terminal_text(b"\x1b(Bok"), "ok");
        assert_eq!(terminal_text(b"tail\x1b"), "tail");
    }

    #[test]
    fn terminal_text_normalizes_newlines_and_controls() {
        assert_eq!(terminal_text(b"one\r\ntwo\r\n"), "one\ntwo\n");
        assert_eq!(terminal_text(b"one\rtwo"), "onetwo");
        assert_eq!(terminal_text(b"a\tb"), "a\tb");
        assert_eq!(terminal_text(b"\x00\x01a\x07b\x08c\x0bd\x7fe\x1f"), "abcde");
    }

    #[test]
    fn terminal_text_decodes_utf8_lossily() {
        assert_eq!(terminal_text("héllo 世界".as_bytes()), "héllo 世界");
        assert_eq!(terminal_text(b"ok\xffbad"), "ok\u{fffd}bad");
        assert_eq!(terminal_text(b"\xc3"), "\u{fffd}");
    }

    #[test]
    fn transcript_tail_enforces_line_cap_and_keeps_partial_tail() {
        let capped = transcript_tail(b"one\ntwo\nthree\nfour", 2, 1024);
        assert_eq!(capped.text, "three\nfour");
        assert!(capped.truncated);

        let partial = transcript_tail(b"one\ntwo\nthree", 2, 1024);
        assert_eq!(partial.text, "two\nthree");
        assert!(partial.truncated);

        let trailing_newline = transcript_tail(b"one\ntwo\n", 10, 1024);
        assert_eq!(trailing_newline.text, "one\ntwo");
        assert!(!trailing_newline.truncated);

        let capped_trailing = transcript_tail(b"one\ntwo\nthree\n", 2, 1024);
        assert_eq!(capped_trailing.text, "two\nthree");
        assert!(capped_trailing.truncated);
    }

    #[test]
    fn transcript_tail_caps_bytes_on_char_boundaries() {
        let aligned = transcript_tail("aa\néé".as_bytes(), 5, 4);
        assert_eq!(aligned.text, "éé");
        assert!(aligned.truncated);

        let shifted = transcript_tail("ab\nééé".as_bytes(), 5, 5);
        assert_eq!(shifted.text, "éé");
        assert!(shifted.truncated);
        assert!(shifted.text.len() <= 5);
    }

    #[test]
    fn transcript_tail_starts_on_clean_line_after_byte_cut() {
        let cut_mid_line = transcript_tail(b"alpha\nbeta\ngamma", 5, 9);
        assert_eq!(cut_mid_line.text, "gamma");
        assert!(cut_mid_line.truncated);

        let cut_on_newline = transcript_tail(b"alpha\nbeta\ngamma", 5, 5);
        assert_eq!(cut_on_newline.text, "gamma");
        assert!(cut_on_newline.truncated);

        let cut_including_newline = transcript_tail(b"alpha\nbeta\ngamma", 5, 6);
        assert_eq!(cut_including_newline.text, "gamma");
        assert!(cut_including_newline.truncated);
    }

    #[test]
    fn transcript_tail_reports_no_truncation_under_limits() {
        let full = transcript_tail(b"hello\nworld", 5, 100);
        assert_eq!(full.text, "hello\nworld");
        assert!(!full.truncated);

        let empty = transcript_tail(b"", 5, 100);
        assert_eq!(empty.text, "");
        assert!(!empty.truncated);
    }

    #[test]
    fn transcript_tail_combines_ansi_and_tail() {
        let bytes = b"\x1b[32mok\x1b[0m\n\x1b]0;title\x07line2";
        let full = transcript_tail(bytes, 5, 1024);
        assert_eq!(full.text, "ok\nline2");
        assert!(!full.truncated);

        let last_line = transcript_tail(bytes, 1, 1024);
        assert_eq!(last_line.text, "line2");
        assert!(last_line.truncated);

        let byte_capped = transcript_tail(bytes, 5, 5);
        assert_eq!(byte_capped.text, "line2");
        assert!(byte_capped.truncated);
    }

    #[test]
    fn agent_attach_check_allows_only_live_ssh_sessions() {
        let sessions = Sessions::default();
        let transcript: SessionTranscript = Arc::new(Mutex::new(Transcript::new()));

        assert_eq!(
            sessions.agent_attach_check(Uuid::new_v4()),
            Err("This session has ended.".to_owned())
        );

        let ssh = Uuid::new_v4();
        sessions.insert_for_test(ssh, SessionKind::Ssh, transcript.clone());
        assert_eq!(sessions.agent_attach_check(ssh), Ok(()));

        for kind in [
            SessionKind::Sftp,
            SessionKind::Local,
            SessionKind::Telnet,
            SessionKind::Raw,
        ] {
            let id = Uuid::new_v4();
            sessions.insert_for_test(id, kind, transcript.clone());
            assert_eq!(
                sessions.agent_attach_check(id),
                Err("The AI agent can only attach to an SSH session.".to_owned())
            );
        }
    }

    #[test]
    fn agent_open_sessions_lists_only_ssh_sessions() {
        let sessions = Sessions::default();
        let transcript: SessionTranscript = Arc::new(Mutex::new(Transcript::new()));
        assert_eq!(sessions.agent_open_sessions().unwrap(), Vec::new());

        let ssh_a = Uuid::new_v4();
        let ssh_b = Uuid::new_v4();
        sessions.insert_for_test(ssh_a, SessionKind::Ssh, transcript.clone());
        sessions.insert_for_test(ssh_b, SessionKind::Ssh, transcript.clone());
        for kind in [
            SessionKind::Sftp,
            SessionKind::Local,
            SessionKind::Telnet,
            SessionKind::Raw,
        ] {
            sessions.insert_for_test(Uuid::new_v4(), kind, transcript.clone());
        }
        let mut expected = vec![(ssh_a, "test".to_owned()), (ssh_b, "test".to_owned())];
        expected.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
        assert_eq!(sessions.agent_open_sessions().unwrap(), expected);
    }

    #[test]
    fn agent_transcript_returns_retained_snapshot_with_drop_flag() {
        let transcript: SessionTranscript = Arc::new(Mutex::new(Transcript::new()));
        let sessions = Sessions::default();
        let id = Uuid::new_v4();
        sessions.insert_for_test(id, SessionKind::Ssh, transcript.clone());

        transcript.lock().unwrap().push_at(b"hello", Instant::now());
        let snapshot = sessions.agent_transcript(id).unwrap();
        assert_eq!(snapshot.bytes, b"hello".to_vec());
        assert!(!snapshot.dropped);

        let big = vec![b'x'; TRANSCRIPT_CAPACITY + 10];
        transcript.lock().unwrap().push_at(&big, Instant::now());
        let snapshot = sessions.agent_transcript(id).unwrap();
        assert!(snapshot.dropped);
        assert_eq!(snapshot.bytes.len(), TRANSCRIPT_CAPACITY);
        assert_eq!(snapshot.bytes.last(), Some(&b'x'));
    }

    #[test]
    fn agent_server_banner_reports_session_banner_or_missing() {
        let sessions = Sessions::default();
        let transcript: SessionTranscript = Arc::new(Mutex::new(Transcript::new()));
        assert_eq!(
            sessions.agent_server_banner(Uuid::new_v4()),
            Err("This session has ended.".to_owned())
        );

        let id = Uuid::new_v4();
        sessions.insert_for_test(id, SessionKind::Ssh, transcript.clone());
        assert_eq!(sessions.agent_server_banner(id), Ok(None));

        sessions.set_server_banner_for_test(id, Some("ExampleSSH_1.0"));
        assert_eq!(
            sessions.agent_server_banner(id),
            Ok(Some("ExampleSSH_1.0".to_owned()))
        );
    }

    #[test]
    fn agent_transcript_rejects_missing_and_non_ssh_sessions() {
        let sessions = Sessions::default();
        let transcript: SessionTranscript = Arc::new(Mutex::new(Transcript::new()));
        assert_eq!(
            sessions.agent_transcript(Uuid::new_v4()).err().as_deref(),
            Some("This session has ended.")
        );

        let id = Uuid::new_v4();
        sessions.insert_for_test(id, SessionKind::Sftp, transcript.clone());
        assert_eq!(
            sessions.agent_transcript(id).err().as_deref(),
            Some("The AI agent can only attach to an SSH session.")
        );
    }

    /// Echoes whatever the agent writes into the transcript and then appends a
    /// canned response, recording every byte it received.
    struct EchoWriter {
        transcript: SessionTranscript,
        received: Arc<Mutex<Vec<u8>>>,
        response: Vec<u8>,
    }

    impl Write for EchoWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.received.lock().unwrap().extend_from_slice(buf);
            if let Ok(mut transcript) = self.transcript.lock() {
                transcript.push(buf);
                transcript.push(&self.response);
            }
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Accepts and discards writes without producing any output.
    struct SilentWriter;

    impl Write for SilentWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn echo_session(response: &[u8]) -> (Sessions, Uuid, SessionTranscript, Arc<Mutex<Vec<u8>>>) {
        let sessions = Sessions::default();
        let id = Uuid::new_v4();
        let transcript: SessionTranscript = Arc::new(Mutex::new(Transcript::new()));
        let received = Arc::new(Mutex::new(Vec::new()));
        let writer = EchoWriter {
            transcript: transcript.clone(),
            received: received.clone(),
            response: response.to_vec(),
        };
        sessions.insert_for_test_with_writer(
            id,
            SessionKind::Ssh,
            transcript.clone(),
            Arc::new(Mutex::new(Box::new(writer))),
        );
        (sessions, id, transcript, received)
    }

    fn silent_session() -> (Sessions, Uuid, SessionTranscript) {
        let sessions = Sessions::default();
        let id = Uuid::new_v4();
        let transcript: SessionTranscript = Arc::new(Mutex::new(Transcript::new()));
        sessions.insert_for_test_with_writer(
            id,
            SessionKind::Ssh,
            transcript.clone(),
            Arc::new(Mutex::new(Box::new(SilentWriter))),
        );
        (sessions, id, transcript)
    }

    #[test]
    fn agent_run_command_captures_echo_and_response() {
        let (sessions, id, _transcript, received) = echo_session(b"\r\nlab-switch# ");
        let cancel = AtomicBool::new(false);
        let outcome = tauri::async_runtime::block_on(sessions.drive_agent_command(
            id,
            "show version",
            Duration::from_secs(3),
            Duration::from_millis(60),
            &cancel,
        ))
        .unwrap();
        assert!(!outcome.timed_out);
        assert!(!outcome.closed);
        assert!(!outcome.truncated);
        let text = String::from_utf8_lossy(&outcome.bytes);
        assert!(text.contains("show version"), "got {text:?}");
        assert!(text.contains("lab-switch# "), "got {text:?}");
        assert_eq!(&*received.lock().unwrap(), b"show version\r");
    }

    #[test]
    fn agent_run_command_flags_truncated_output() {
        let response = vec![b'y'; TRANSCRIPT_CAPACITY + 1024];
        let (sessions, id, _transcript, _received) = echo_session(&response);
        let cancel = AtomicBool::new(false);
        let outcome = tauri::async_runtime::block_on(sessions.drive_agent_command(
            id,
            "show version",
            Duration::from_secs(3),
            Duration::from_millis(60),
            &cancel,
        ))
        .unwrap();
        assert!(outcome.truncated);
        assert!(outcome.bytes.len() <= TRANSCRIPT_CAPACITY);
        assert!(!outcome.timed_out);
        assert!(!outcome.closed);
    }

    #[test]
    fn agent_run_command_reports_timeout_with_empty_output() {
        let (sessions, id, _transcript) = silent_session();
        let cancel = AtomicBool::new(false);
        let outcome = tauri::async_runtime::block_on(sessions.drive_agent_command(
            id,
            "show version",
            Duration::from_millis(120),
            Duration::from_millis(60),
            &cancel,
        ))
        .unwrap();
        assert!(outcome.timed_out);
        assert!(outcome.bytes.is_empty());
        assert!(!outcome.closed);
        assert!(!outcome.truncated);
    }

    #[test]
    fn agent_run_command_rejects_a_busy_session() {
        let (sessions, id, transcript) = silent_session();
        transcript.lock().unwrap().push(b".");
        let feeder = transcript.clone();
        let feeder_thread = thread::spawn(move || {
            for _ in 0..4 {
                thread::sleep(Duration::from_millis(60));
                feeder.lock().unwrap().push(b".");
            }
        });
        let cancel = AtomicBool::new(false);
        let result = tauri::async_runtime::block_on(sessions.drive_agent_command(
            id,
            "show version",
            Duration::from_secs(3),
            Duration::from_millis(150),
            &cancel,
        ));
        feeder_thread.join().unwrap();
        assert!(
            result.unwrap_err().contains("busy"),
            "expected a busy error"
        );
    }

    #[test]
    fn agent_run_command_returns_cancelled_when_already_cancelled() {
        let (sessions, id, _transcript) = silent_session();
        let cancel = AtomicBool::new(true);
        let result = tauri::async_runtime::block_on(sessions.drive_agent_command(
            id,
            "show version",
            Duration::from_secs(3),
            Duration::from_millis(60),
            &cancel,
        ));
        assert_eq!(result.unwrap_err(), "Cancelled.");
    }

    #[test]
    fn agent_run_command_stops_promptly_when_cancelled_while_waiting() {
        let (sessions, id, _transcript) = silent_session();
        let cancel = Arc::new(AtomicBool::new(false));
        let flag = cancel.clone();
        let canceller = thread::spawn(move || {
            thread::sleep(Duration::from_millis(80));
            flag.store(true, Ordering::Relaxed);
        });
        let started = Instant::now();
        let result = tauri::async_runtime::block_on(sessions.drive_agent_command(
            id,
            "show version",
            Duration::from_secs(3),
            Duration::from_millis(60),
            cancel.as_ref(),
        ));
        canceller.join().unwrap();
        assert_eq!(result.unwrap_err(), "Cancelled.");
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn agent_run_command_reports_closed_session() {
        let (sessions, id, _transcript) = silent_session();
        let remover = sessions.clone();
        let closer = thread::spawn(move || {
            thread::sleep(Duration::from_millis(100));
            remover.remove(id);
        });
        let cancel = AtomicBool::new(false);
        let outcome = tauri::async_runtime::block_on(sessions.drive_agent_command(
            id,
            "show version",
            Duration::from_secs(3),
            Duration::from_millis(60),
            &cancel,
        ))
        .unwrap();
        closer.join().unwrap();
        assert!(outcome.closed);
        assert!(!outcome.timed_out);
        assert!(outcome.bytes.is_empty());
    }

    fn post_quantum_host_key_capabilities() -> SshCapabilities {
        SshCapabilities {
            version: "10.6p1".into(),
            kex: vec!["mlkem768x25519-sha256".into(), "curve25519-sha256".into()],
            host_key_algorithms: vec![
                "ssh-ed25519-cert-v01@openssh.com".into(),
                "ssh-ed25519".into(),
                "ssh-mldsa44-ed25519-cert-v01@openssh.com".into(),
                "ssh-mldsa44-ed25519".into(),
                "ssh-mldsa65-ed25519".into(),
                "ssh-mldsa87-ed25519-cert-v01@openssh.com".into(),
                "ssh-mldsa87-p384".into(),
                "ssh-mldsa87-p384-cert-v01@openssh.com".into(),
                "ssh-mldsa44".into(),
                "ssh-mldsa44-ed25519-extra".into(),
                "ssh-mldsa44-p384".into(),
                "rsa-sha2-512".into(),
            ],
            post_quantum_kex: vec!["mlkem768x25519-sha256".into()],
            post_quantum_host_keys: vec![
                "ssh-mldsa44-ed25519-cert-v01@openssh.com".into(),
                "ssh-mldsa44-ed25519".into(),
                "ssh-mldsa65-ed25519".into(),
                "ssh-mldsa87-p384".into(),
                "ssh-mldsa87-p384-cert-v01@openssh.com".into(),
                "ssh-mldsa44".into(),
                "ssh-mldsa44-p384".into(),
            ],
        }
    }

    #[test]
    fn host_key_policy_defaults_and_serializes_as_kebab_case() {
        let options: SshOptions =
            serde_json::from_value(serde_json::json!({ "compression": true })).unwrap();
        assert_eq!(options.host_key_policy, HostKeyPolicy::Default);

        for (policy, serialized) in [
            (HostKeyPolicy::Default, "default"),
            (HostKeyPolicy::PostQuantum, "post-quantum"),
            (HostKeyPolicy::PostQuantumOnly, "post-quantum-only"),
        ] {
            let mut options = SshOptions::default();
            options.host_key_policy = policy;
            let value = serde_json::to_value(&options).unwrap();
            assert_eq!(value["hostKeyPolicy"], serialized);
            let reloaded: SshOptions = serde_json::from_value(value).unwrap();
            assert_eq!(reloaded.host_key_policy, policy);
        }
    }

    #[test]
    fn resolves_host_key_policy_against_the_effective_destination_list() {
        let capabilities = post_quantum_host_key_capabilities();
        let endpoint: Endpoint = serde_json::from_value::<Endpoint>(serde_json::json!({
            "host": "router", "username": "operator", "port": null
        }))
        .unwrap()
        .validated()
        .unwrap();

        assert_eq!(
            endpoint.resolve_host_key_capabilities(&capabilities).unwrap(),
            None
        );

        let mut preferred = endpoint.clone();
        preferred.options.host_key_policy = HostKeyPolicy::PostQuantum;
        assert_eq!(
            preferred
                .resolve_host_key_capabilities(&capabilities)
                .unwrap()
                .as_deref(),
            Some(
                "ssh-mldsa44-ed25519-cert-v01@openssh.com,ssh-mldsa44-ed25519,ssh-mldsa87-p384,ssh-mldsa87-p384-cert-v01@openssh.com,ssh-ed25519-cert-v01@openssh.com,ssh-ed25519,ssh-mldsa65-ed25519,ssh-mldsa87-ed25519-cert-v01@openssh.com,ssh-mldsa44,ssh-mldsa44-ed25519-extra,ssh-mldsa44-p384,rsa-sha2-512"
            )
        );

        let mut required = endpoint.clone();
        required.options.host_key_policy = HostKeyPolicy::PostQuantumOnly;
        assert_eq!(
            required
                .resolve_host_key_capabilities(&capabilities)
                .unwrap()
                .as_deref(),
            Some(
                "ssh-mldsa44-ed25519-cert-v01@openssh.com,ssh-mldsa44-ed25519,ssh-mldsa87-p384,ssh-mldsa87-p384-cert-v01@openssh.com"
            )
        );
    }

    #[test]
    fn host_key_policy_fails_closed_when_the_effective_list_has_no_mldsa() {
        let mut endpoint: Endpoint = serde_json::from_value::<Endpoint>(serde_json::json!({
            "host": "router", "username": "operator", "port": null,
            "options": { "hostKeyPolicy": "post-quantum-only" }
        }))
        .unwrap();
        let disabled = SshCapabilities {
            version: "10.6p1".into(),
            kex: vec!["curve25519-sha256".into()],
            host_key_algorithms: vec![
                "ssh-ed25519".into(),
                "ssh-mldsa44".into(),
                "ssh-mldsa44-ed25519-extra".into(),
            ],
            post_quantum_kex: Vec::new(),
            post_quantum_host_keys: vec!["ssh-mldsa44-ed25519".into()],
        };
        let error = endpoint
            .resolve_host_key_capabilities(&disabled)
            .unwrap_err();
        assert!(error.contains("HostKeyAlgorithms"), "{error}");
        assert!(error.contains("ML-DSA"), "{error}");
        assert!(error.contains("OpenSSH 10.6p1"), "{error}");
        assert!(!error.contains("Install OpenSSH"), "{error}");

        endpoint.options.host_key_policy = HostKeyPolicy::PostQuantum;
        assert_eq!(
            endpoint
            .resolve_host_key_capabilities(&disabled)
                .unwrap()
                .as_deref(),
            Some("ssh-ed25519,ssh-mldsa44,ssh-mldsa44-ed25519-extra")
        );

        let legacy = SshCapabilities {
            version: "9.5p2".into(),
            host_key_algorithms: vec!["ssh-ed25519".into()],
            ..SshCapabilities::default()
        };
        endpoint.options.host_key_policy = HostKeyPolicy::PostQuantumOnly;
        let error = endpoint.resolve_host_key_capabilities(&legacy).unwrap_err();
        assert!(error.contains("OpenSSH 9.5p2"), "{error}");
        assert!(error.contains("OpenSSH 10.0"), "{error}");
    }

    #[test]
    fn host_key_resolution_validates_probes_the_destination_and_fails_on_probe_error() {
        let invalid: Endpoint = serde_json::from_value::<Endpoint>(serde_json::json!({
            "host": "not a host", "username": "operator", "port": null,
            "options": { "hostKeyPolicy": "post-quantum" }
        }))
        .unwrap();
        let probed = std::cell::Cell::new(false);
        let error = invalid
            .resolved_host_keys_using(|_| {
                probed.set(true);
                None
            })
            .unwrap_err();
        assert!(!probed.get(), "invalid destination must not be probed");
        assert!(error.contains("hostname"), "{error}");

        let endpoint: Endpoint = serde_json::from_value::<Endpoint>(serde_json::json!({
            "host": "router", "username": "operator", "port": 2222,
            "options": {
                "identityFile": "/keys/id_ed25519",
                "certificateFile": "/keys/id_ed25519-cert.pub",
                "jumpHost": "jump@bastion",
                "hostKeyPolicy": "post-quantum"
            }
        }))
        .unwrap()
        .validated()
        .unwrap();
        let seen: std::cell::RefCell<Option<Vec<String>>> = std::cell::RefCell::new(None);
        let resolved = endpoint
            .resolved_host_keys_using(|args| {
                *seen.borrow_mut() = Some(args.to_vec());
                Some(post_quantum_host_key_capabilities())
            })
            .unwrap();
        assert!(resolved.is_some());
        let args = seen.borrow_mut().take().unwrap();
        assert!(args.windows(2).any(|pair| pair == ["-i", "/keys/id_ed25519"]));
        assert!(args
            .windows(2)
            .any(|pair| pair == ["-J", "jump@bastion"]));
        assert!(args.windows(2).any(|pair| pair == ["-p", "2222"]));
        assert_eq!(
            &args[args.len() - 2..],
            ["--".to_string(), "router".to_string()]
        );

        let error = endpoint.resolved_host_keys_using(|_| None).unwrap_err();
        assert!(error.contains("Could not determine"), "{error}");
        assert!(error.contains("host key algorithms"), "{error}");
        assert!(!error.contains("HostKeyAlgorithms"), "{error}");
    }

    #[test]
    fn default_host_key_policy_does_not_probe_the_destination() {
        let endpoint: Endpoint = serde_json::from_value::<Endpoint>(serde_json::json!({
            "host": "router", "username": "operator", "port": null
        }))
        .unwrap()
        .validated()
        .unwrap();
        let resolved = endpoint
            .resolved_host_keys_using(|_| {
                panic!("the default host key policy must leave the destination probe untouched")
            })
            .unwrap();
        assert_eq!(resolved, None);
    }

    #[test]
    fn host_key_override_is_applied_to_ssh_sftp_and_transfer_without_mux_or_legacy_retry() {
        let endpoint: Endpoint = serde_json::from_value::<Endpoint>(serde_json::json!({
            "host": "router", "username": "operator", "port": null,
            "options": { "hostKeyPolicy": "post-quantum-only" }
        }))
        .unwrap()
        .validated()
        .unwrap();
        let host_keys = Some(
            "ssh-mldsa44-ed25519-cert-v01@openssh.com,ssh-mldsa44-ed25519",
        );
        let kex = Some("mlkem768x25519-sha256");
        let session = |kind: SessionKind| {
            endpoint
                .command_with_vault(kind, false, true, kex, host_keys)
                .get_argv()
                .iter()
                .map(|arg| arg.to_string_lossy().into_owned())
                .collect::<Vec<_>>()
        };
        let transfer = {
            let command = endpoint.transfer_command(false, true, kex, host_keys);
            std::iter::once(command.get_program().to_string_lossy().into_owned())
                .chain(
                    command
                        .get_args()
                        .map(|arg| arg.to_string_lossy().into_owned()),
                )
                .collect::<Vec<_>>()
        };
        for argv in [
            session(SessionKind::Ssh),
            session(SessionKind::Sftp),
            transfer,
        ] {
            assert!(argv.iter().any(|arg| {
                arg == "HostKeyAlgorithms=ssh-mldsa44-ed25519-cert-v01@openssh.com,ssh-mldsa44-ed25519"
            }));
            assert!(
                argv.iter()
                    .any(|arg| arg == "KexAlgorithms=mlkem768x25519-sha256")
            );
            assert!(argv.iter().any(|arg| arg == "StrictHostKeyChecking=ask"));
            assert!(
                argv.windows(2)
                    .any(|pair| pair == ["-o", "ControlMaster=no"])
            );
            assert!(
                argv.windows(2)
                    .any(|pair| pair == ["-o", "ControlPath=none"])
            );
            assert!(
                !argv.iter().any(|arg| arg == "HostKeyAlgorithms=+ssh-rsa"),
                "a host key override must not be bypassed by the legacy retry: {argv:?}"
            );
        }

        let vault_arguments = endpoint
            .command_with_vault(SessionKind::Ssh, true, true, None, host_keys)
            .get_argv()
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        assert!(
            !vault_arguments
                .iter()
                .any(|arg| arg == "HostKeyAlgorithms=+ssh-rsa")
        );
        assert!(
            vault_arguments
                .iter()
                .any(|arg| arg.starts_with("HostKeyAlgorithms=ssh-mldsa"))
        );

        let default_arguments = endpoint
            .command_with_vault(SessionKind::Ssh, false, false, None, None)
            .get_argv()
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        assert!(
            !default_arguments
                .iter()
                .any(|arg| arg.starts_with("HostKeyAlgorithms="))
        );
    }
}
