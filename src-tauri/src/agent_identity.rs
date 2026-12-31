//! Device identification for the AI agent: platform signatures from the SSH
//! server banner, the login banner and prompt, and version-command output.

use serde::{Deserialize, Serialize};

/// Longest version string kept in a device identity.
pub(crate) const MAX_VERSION_CHARS: usize = 40;

/// Longest sanitized software/banner string kept as evidence.
const MAX_SOFTWARE_CHARS: usize = 120;

/// Only this many trailing bytes of terminal text are inspected for prompts.
const PROMPT_WINDOW_BYTES: usize = 8 * 1024;

/// The command dialect the agent detected or the operator chose.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Platform {
    ShowCli,
    DisplayCli,
    Shell,
}

impl Platform {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::ShowCli => "show-style CLI",
            Self::DisplayCli => "display-style CLI",
            Self::Shell => "shell",
        }
    }

    pub(crate) fn command_style(self) -> &'static str {
        match self {
            Self::ShowCli => "show",
            Self::DisplayCli => "display",
            Self::Shell => "shell",
        }
    }

    pub(crate) fn profile(self) -> PlatformProfile {
        match self {
            Self::ShowCli => PlatformProfile {
                pager_off: "terminal length 0",
                config_entry: "configure terminal",
                read_only: &[
                    "show version",
                    "show running-config",
                    "show interfaces status",
                    "show ip interface brief",
                    "show ip route",
                ],
            },
            Self::DisplayCli => PlatformProfile {
                pager_off: "screen-length 0 temporary",
                config_entry: "system-view",
                read_only: &[
                    "display version",
                    "display current-configuration",
                    "display interface brief",
                    "display ip interface brief",
                    "display ip routing-table",
                ],
            },
            Self::Shell => PlatformProfile {
                pager_off: "none (use PAGER=cat or non-interactive flags)",
                config_entry: "not applicable",
                read_only: &[
                    "uname -a",
                    "cat /etc/os-release",
                    "hostname",
                    "ip addr",
                    "ip route",
                    "df -h",
                ],
            },
        }
    }
}

pub(crate) struct PlatformProfile {
    pub(crate) pager_off: &'static str,
    pub(crate) config_entry: &'static str,
    pub(crate) read_only: &'static [&'static str],
}

/// Lowercase substring signatures mapped to a command dialect. The first
/// match wins. No keyword may be a substring of an earlier keyword for a
/// different platform (otherwise it would be shadowed).
const SIGNATURES: &[(&str, Platform)] = &[
    // Show-style CLIs.
    ("cisco nx-os", Platform::ShowCli),
    ("cisco ios", Platform::ShowCli),
    ("ios xe", Platform::ShowCli),
    ("ios-xe", Platform::ShowCli),
    ("ios xr", Platform::ShowCli),
    ("ios-xr", Platform::ShowCli),
    ("nx-os", Platform::ShowCli),
    ("nxos", Platform::ShowCli),
    ("arista", Platform::ShowCli),
    ("junos", Platform::ShowCli),
    ("extreme networks", Platform::ShowCli),
    ("extremexos", Platform::ShowCli),
    ("fortios", Platform::ShowCli),
    ("fortigate", Platform::ShowCli),
    ("fortinet", Platform::ShowCli),
    ("pan-os", Platform::ShowCli),
    ("palo alto", Platform::ShowCli),
    ("arubaos", Platform::ShowCli),
    ("aruba", Platform::ShowCli),
    ("fastiron", Platform::ShowCli),
    ("brocade", Platform::ShowCli),
    // Display-style CLIs.
    ("huawei", Platform::DisplayCli),
    ("versatile routing platform", Platform::DisplayCli),
    ("quidway", Platform::DisplayCli),
    ("h3c", Platform::DisplayCli),
    ("comware", Platform::DisplayCli),
    // Unix / shell platforms.
    ("ubuntu", Platform::Shell),
    ("debian", Platform::Shell),
    ("freebsd", Platform::Shell),
    ("openbsd", Platform::Shell),
    ("netbsd", Platform::Shell),
    ("bsd", Platform::Shell),
    ("darwin", Platform::Shell),
    ("macos", Platform::Shell),
    ("linux", Platform::Shell),
    ("openssh", Platform::Shell),
    ("centos", Platform::Shell),
    ("red hat", Platform::Shell),
    ("fedora", Platform::Shell),
    ("alpine", Platform::Shell),
    ("unix", Platform::Shell),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum DetectionMethod {
    Banner,
    Prompt,
    Probe,
    Override,
}

impl DetectionMethod {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Banner => "detected by banner",
            Self::Prompt => "guessed from prompt",
            Self::Probe => "confirmed by probe",
            Self::Override => "set manually",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Confidence {
    Low,
    Medium,
    High,
}

impl Confidence {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

/// What the agent knows about the attached device's platform.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DeviceIdentity {
    pub(crate) platform: Option<Platform>,
    pub(crate) version: Option<String>,
    pub(crate) confidence: Option<Confidence>,
    pub(crate) method: Option<DetectionMethod>,
    /// Short sanitized description of what matched; never sent to the model.
    pub(crate) evidence: Option<String>,
}

impl DeviceIdentity {
    pub(crate) fn unknown() -> Self {
        Self {
            platform: None,
            version: None,
            confidence: None,
            method: None,
            evidence: None,
        }
    }

    pub(crate) fn is_known(&self) -> bool {
        self.platform.is_some()
    }
}

/// Candidate probe commands, in order, while the platform is unknown.
pub(crate) fn candidate_probes(identity: &DeviceIdentity) -> &'static [&'static str] {
    if identity.is_known() {
        return &[];
    }
    &[
        "show version",
        "display version",
        "get system status",
        "/system resource print",
        "uname -s",
        "cat /etc/os-release",
    ]
}

/// Identity from the SSH server software banner (medium confidence).
pub(crate) fn from_banner(software: &str) -> DeviceIdentity {
    let sanitized = sanitize_software(software);
    let Some(platform) = match_platform(&sanitized) else {
        return DeviceIdentity::unknown();
    };
    DeviceIdentity {
        platform: Some(platform),
        version: extract_version(&sanitized),
        confidence: Some(Confidence::Medium),
        method: Some(DetectionMethod::Banner),
        evidence: Some(sanitized),
    }
}

/// Identity guessed from login banner and prompt text (low confidence).
pub(crate) fn from_prompt(text: &str) -> DeviceIdentity {
    let mut start = text.len().saturating_sub(PROMPT_WINDOW_BYTES);
    while start < text.len() && !text.is_char_boundary(start) {
        start += 1;
    }
    let tail = &text[start..];

    if let Some(platform) = match_platform(tail) {
        return DeviceIdentity {
            platform: Some(platform),
            version: None,
            confidence: Some(Confidence::Low),
            method: Some(DetectionMethod::Prompt),
            evidence: Some("terminal text".to_string()),
        };
    }

    let recent: Vec<&str> = tail
        .lines()
        .map(str::trim_end)
        .filter(|line| !line.is_empty())
        .collect();
    let looks_like_shell_prompt = recent
        .iter()
        .rev()
        .take(3)
        .any(|line| line.contains('@') && (line.ends_with('$') || line.ends_with('#')));
    if looks_like_shell_prompt {
        return DeviceIdentity {
            platform: Some(Platform::Shell),
            version: None,
            confidence: Some(Confidence::Low),
            method: Some(DetectionMethod::Prompt),
            evidence: Some("shell prompt".to_string()),
        };
    }

    DeviceIdentity::unknown()
}

/// Identity parsed from a version-command reply (high confidence).
pub(crate) fn from_probe_output(text: &str) -> Option<DeviceIdentity> {
    let platform = match_platform(text)?;
    Some(DeviceIdentity {
        platform: Some(platform),
        version: extract_version(text),
        confidence: Some(Confidence::High),
        method: Some(DetectionMethod::Probe),
        evidence: Some("version command output".to_string()),
    })
}

/// Extract the remote software string from OpenSSH verbose output.
pub(crate) fn server_software_from_debug(text: &str) -> Option<String> {
    const PHRASE: &str = "remote software version ";
    for line in text.lines() {
        let Some(idx) = line.find(PHRASE) else {
            continue;
        };
        let rest = &line[idx + PHRASE.len()..];
        let cleaned = sanitize_software(rest);
        if cleaned.chars().count() <= 1 {
            return None;
        }
        return Some(cleaned);
    }
    None
}

/// The system-prompt block describing the identity or how to probe for it.
pub(crate) fn system_prompt_section(identity: &DeviceIdentity) -> String {
    let Some(platform) = identity.platform else {
        let candidates = backticked_list(candidate_probes(identity));
        return format!(
            "Device identity: unknown. Identify the platform before choosing platform-specific commands: run one harmless version probe with run_command, trying the candidates in order: {candidates}. Probing is subject to the agent.md policy and may wait for operator approval; if a probe is refused, tell the operator which command you need and why.\n"
        );
    };

    let profile = platform.profile();
    let method = identity.method.unwrap_or(DetectionMethod::Prompt).label();
    let confidence = identity.confidence.unwrap_or(Confidence::Low).label();
    let version_part = match &identity.version {
        Some(version) => format!(", version {version}"),
        None => String::new(),
    };
    format!(
        "Device identity: {}{version_part} ({method}, confidence {confidence}).\nPlatform guidance: disable paging with `{}`; configuration mode is entered with `{}`. Prefer these read-only commands: {}.\n",
        platform.label(),
        profile.pager_off,
        profile.config_entry,
        backticked_list(profile.read_only),
    )
}

/// Remove control characters, trim, and cap to a safe evidence length.
fn sanitize_software(text: &str) -> String {
    let filtered: String = text.chars().filter(|c| !c.is_control()).collect();
    cap_chars(filtered.trim(), MAX_SOFTWARE_CHARS)
}

/// Cap a string to `max` characters on a char boundary.
fn cap_chars(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_string()
    } else {
        text.chars().take(max).collect()
    }
}

/// First signature match in `text`, ignoring control bytes.
fn match_platform(text: &str) -> Option<Platform> {
    let cleaned: String = text.chars().filter(|c| !c.is_control()).collect();
    let lower = cleaned.to_ascii_lowercase();
    SIGNATURES
        .iter()
        .find(|(keyword, _)| lower.contains(*keyword))
        .map(|(_, platform)| *platform)
}

fn is_version_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '(' | ')' | '-' | '+')
}

fn has_digit_dot_digit(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes
        .windows(3)
        .any(|w| w[0].is_ascii_digit() && w[1] == b'.' && w[2].is_ascii_digit())
}

/// Trim trailing punctuation and cap to `MAX_VERSION_CHARS`; must contain a digit.
fn finalize_version(token: &str) -> Option<String> {
    let trimmed = token.trim_end_matches(['.', ',', ';', ':']);
    if trimmed.is_empty() || !trimmed.chars().any(|c| c.is_ascii_digit()) {
        return None;
    }
    let capped = cap_chars(trimmed, MAX_VERSION_CHARS);
    let cleaned = capped.trim_end_matches(['.', ',', ';', ':']);
    if cleaned.is_empty() || !cleaned.chars().any(|c| c.is_ascii_digit()) {
        return None;
    }
    Some(cleaned.to_string())
}

fn extract_version(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let lower_bytes = lower.as_bytes();
    let text_bytes = text.as_bytes();
    const KEYWORD: &str = "version";

    let mut search = 0;
    while let Some(rel) = lower[search..].find(KEYWORD) {
        let idx = search + rel;
        let after = idx + KEYWORD.len();
        let before_boundary = idx == 0 || !lower_bytes[idx - 1].is_ascii_alphanumeric();
        let after_boundary =
            after >= lower_bytes.len() || !lower_bytes[after].is_ascii_alphanumeric();
        if before_boundary && after_boundary {
            let mut pos = after;
            while pos < text_bytes.len() && matches!(text_bytes[pos], b' ' | b'\t' | b':' | b'=') {
                pos += 1;
            }
            let mut token = String::new();
            for ch in text[pos..].chars() {
                if is_version_char(ch) {
                    token.push(ch);
                } else {
                    break;
                }
            }
            if let Some(version) = finalize_version(&token) {
                return Some(version);
            }
        }
        search = after;
    }

    for token in text.split_whitespace() {
        if !has_digit_dot_digit(token) {
            continue;
        }
        for run in token.split(|c: char| !is_version_char(c)) {
            if !has_digit_dot_digit(run) {
                continue;
            }
            if let Some(version) = finalize_version(run) {
                return Some(version);
            }
        }
    }
    None
}

fn backticked_list(items: &[&str]) -> String {
    items
        .iter()
        .map(|item| format!("`{item}`"))
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
fn sample_keyword(platform: Platform) -> &'static str {
    SIGNATURES
        .iter()
        .find(|(keyword, p)| *p == platform && !keyword.chars().any(char::is_whitespace))
        .map(|(keyword, _)| *keyword)
        .expect("every platform has a whitespace-free signature keyword")
}

#[cfg(test)]
pub(crate) fn sample_probe_output(platform: Platform) -> String {
    format!("{} system\nVersion 7.1\n", sample_keyword(platform))
}

#[cfg(test)]
pub(crate) fn sample_banner(platform: Platform) -> String {
    format!("SSH-2.0-{}-7.1", sample_keyword(platform))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keyword_of(platform: Platform) -> &'static str {
        SIGNATURES
            .iter()
            .find(|(_, p)| *p == platform)
            .map(|(keyword, _)| *keyword)
            .expect("platform has a signature")
    }

    #[test]
    fn server_software_parses_typical_debug_line() {
        let text = "debug1: Remote protocol version 2.0, remote software version ExampleSSH_8.9p1 build-1\n\
                    debug1: compat_banner: no match\n";
        assert_eq!(
            server_software_from_debug(text),
            Some("ExampleSSH_8.9p1 build-1".to_string())
        );
    }

    #[test]
    fn server_software_handles_crlf_and_no_newline() {
        let crlf = "debug1: Remote protocol version 2.0, remote software version Acme-1.5\r\n";
        assert_eq!(
            server_software_from_debug(crlf),
            Some("Acme-1.5".to_string())
        );
        let no_newline = "debug1: Remote protocol version 2.0, remote software version Acme-2.0";
        assert_eq!(
            server_software_from_debug(no_newline),
            Some("Acme-2.0".to_string())
        );
    }

    #[test]
    fn server_software_rejects_garbage_empty_and_single_char() {
        assert_eq!(server_software_from_debug(""), None);
        assert_eq!(server_software_from_debug("nothing to see here"), None);
        assert_eq!(
            server_software_from_debug(
                "debug1: Remote protocol version 2.0, remote software version \n"
            ),
            None
        );
        assert_eq!(
            server_software_from_debug(
                "debug1: Remote protocol version 2.0, remote software version X\n"
            ),
            None
        );
    }

    #[test]
    fn server_software_strips_controls_and_caps_length() {
        let noisy = "debug1: remote software version A\x01B\x07C\r\n";
        assert_eq!(server_software_from_debug(noisy), Some("ABC".to_string()));
        let long = format!("debug1: remote software version {}\n", "a".repeat(300));
        let parsed = server_software_from_debug(&long).expect("long banner parses");
        assert_eq!(parsed.chars().count(), 120);
    }

    #[test]
    fn every_signature_maps_to_its_platform() {
        for (keyword, platform) in SIGNATURES {
            let banner = format!("SSH-2.0-{keyword}-1.0");
            let identity = from_banner(&banner);
            assert_eq!(
                identity.platform,
                Some(*platform),
                "keyword {keyword:?} should map to {platform:?}"
            );
        }
    }

    #[test]
    fn from_banner_known_and_unknown() {
        for platform in [Platform::ShowCli, Platform::DisplayCli, Platform::Shell] {
            let keyword = sample_keyword(platform);
            let banner = format!("SSH-2.0-{keyword}-1.0 Version 9.9");
            let identity = from_banner(&banner);
            assert_eq!(identity.platform, Some(platform));
            assert_eq!(identity.version.as_deref(), Some("9.9"));
            assert_eq!(identity.confidence, Some(Confidence::Medium));
            assert_eq!(identity.method, Some(DetectionMethod::Banner));
            assert!(identity.evidence.is_some());
        }

        let unknown = from_banner("SSH-2.0-GenericDevice-1.0");
        assert_eq!(unknown, DeviceIdentity::unknown());
        assert!(!unknown.is_known());
    }

    #[test]
    fn from_banner_sanitizes_evidence() {
        let keyword = sample_keyword(Platform::ShowCli);
        let noisy = format!("\x1b[31m{keyword}\x01\x00-1.0\r\n");
        let identity = from_banner(&noisy);
        assert_eq!(identity.platform, Some(Platform::ShowCli));
        let evidence = identity.evidence.expect("evidence present");
        assert!(evidence.chars().all(|c| !c.is_control()));
        assert!(!evidence.contains('\n'));
        assert!(!evidence.contains('\r'));

        let long = format!("{keyword}{}", "a".repeat(300));
        let identity = from_banner(&long);
        assert_eq!(identity.platform, Some(Platform::ShowCli));
        let evidence = identity.evidence.expect("evidence present");
        assert_eq!(evidence.chars().count(), 120);
    }

    #[test]
    fn extract_version_handles_common_forms() {
        assert_eq!(
            extract_version("Software Version 15.2"),
            Some("15.2".to_string())
        );
        assert_eq!(
            extract_version("Example Software, Version 15.2(4)E10, RELEASE"),
            Some("15.2(4)E10".to_string())
        );
        assert_eq!(extract_version("Version 7.1"), Some("7.1".to_string()));
        assert_eq!(
            extract_version("Example OS\nVERSION_ID=\"24.04\"\n"),
            Some("24.04".to_string())
        );
        assert_eq!(
            extract_version("example kernel 6.8.0-generic"),
            Some("6.8.0-generic".to_string())
        );
        assert_eq!(extract_version("version: 2.0;"), Some("2.0".to_string()));
    }

    #[test]
    fn extract_version_rejects_unusable_and_caps_length() {
        assert_eq!(extract_version("Version Unknown"), None);
        assert_eq!(extract_version("no version here"), None);
        assert_eq!(extract_version("words only, no numbers"), None);
        assert_eq!(extract_version(""), None);
        assert_eq!(extract_version("Version 7"), Some("7".to_string()));

        let overlong = format!("Version 1.{}", "2".repeat(100));
        let version = extract_version(&overlong).expect("overlong version still parses");
        assert_eq!(version.chars().count(), MAX_VERSION_CHARS);
    }

    #[test]
    fn from_prompt_matches_signature_in_terminal_tail() {
        for platform in [Platform::ShowCli, Platform::DisplayCli, Platform::Shell] {
            let keyword = keyword_of(platform);
            let text = format!("Welcome\n{keyword} login:\n");
            let identity = from_prompt(&text);
            assert_eq!(identity.platform, Some(platform));
            assert_eq!(identity.version, None);
            assert_eq!(identity.confidence, Some(Confidence::Low));
            assert_eq!(identity.method, Some(DetectionMethod::Prompt));
            assert_eq!(identity.evidence.as_deref(), Some("terminal text"));
        }
    }

    #[test]
    fn from_prompt_shell_heuristic_and_unknown() {
        let dollar = from_prompt("Last login: yesterday\nuser@host:~$ ");
        assert_eq!(dollar.platform, Some(Platform::Shell));
        assert_eq!(dollar.confidence, Some(Confidence::Low));
        assert_eq!(dollar.method, Some(DetectionMethod::Prompt));
        assert_eq!(dollar.evidence.as_deref(), Some("shell prompt"));

        let hash = from_prompt("some output\nroot@host:~#");
        assert_eq!(hash.platform, Some(Platform::Shell));
        assert_eq!(hash.evidence.as_deref(), Some("shell prompt"));

        let unknown = from_prompt("hello world\nnothing here\n");
        assert_eq!(unknown, DeviceIdentity::unknown());

        let old_prompt = from_prompt("user@host:~$\nline one\nline two\nline three\n");
        assert_eq!(old_prompt, DeviceIdentity::unknown());
    }

    #[test]
    fn from_prompt_only_inspects_last_8kib() {
        let keyword = sample_keyword(Platform::ShowCli);
        let early = format!("{keyword}\n{}", "filler line\n".repeat(900));
        assert_eq!(from_prompt(&early), DeviceIdentity::unknown());

        let late = format!("{}\n{keyword}\n", "filler line\n".repeat(900));
        let identity = from_prompt(&late);
        assert_eq!(identity.platform, Some(Platform::ShowCli));
        assert_eq!(identity.evidence.as_deref(), Some("terminal text"));
    }

    #[test]
    fn from_probe_output_matches_every_platform() {
        for platform in [Platform::ShowCli, Platform::DisplayCli, Platform::Shell] {
            let sample = sample_probe_output(platform);
            let identity = from_probe_output(&sample).expect("sample probe output matches");
            assert_eq!(identity.platform, Some(platform));
            assert_eq!(identity.confidence, Some(Confidence::High));
            assert_eq!(identity.method, Some(DetectionMethod::Probe));
            assert_eq!(identity.evidence.as_deref(), Some("version command output"));
            assert!(identity.version.is_some());
        }
    }

    #[test]
    fn from_probe_output_none_and_control_bytes() {
        assert_eq!(from_probe_output("nothing recognizable here"), None);
        assert_eq!(from_probe_output(""), None);

        let keyword = sample_keyword(Platform::DisplayCli);
        let mut noisy = String::new();
        for (index, ch) in keyword.chars().enumerate() {
            noisy.push(ch);
            if index == 0 {
                noisy.push('\x01');
            }
        }
        let text = format!("\x1b[32m{noisy}\x07\nVersion 2.3\n");
        let identity = from_probe_output(&text).expect("control bytes are ignored");
        assert_eq!(identity.platform, Some(Platform::DisplayCli));
        assert_eq!(identity.confidence, Some(Confidence::High));
        assert_eq!(identity.version.as_deref(), Some("2.3"));
    }

    #[test]
    fn candidate_probes_depend_on_known_state() {
        let unknown = DeviceIdentity::unknown();
        assert_eq!(
            candidate_probes(&unknown),
            &[
                "show version",
                "display version",
                "get system status",
                "/system resource print",
                "uname -s",
                "cat /etc/os-release",
            ]
        );

        let known = from_probe_output(&sample_probe_output(Platform::ShowCli)).unwrap();
        assert!(candidate_probes(&known).is_empty());
    }

    #[test]
    fn system_prompt_section_known() {
        for platform in [Platform::ShowCli, Platform::DisplayCli, Platform::Shell] {
            let identity = from_probe_output(&sample_probe_output(platform)).unwrap();
            let section = system_prompt_section(&identity);

            assert!(section.contains("Device identity: "));
            assert!(section.contains(platform.label()));
            assert!(section.contains(&format!(
                ", version {}",
                identity.version.as_deref().unwrap()
            )));
            assert!(section.contains(DetectionMethod::Probe.label()));
            assert!(section.contains(&format!("confidence {}", Confidence::High.label())));

            let profile = platform.profile();
            assert!(section.contains(profile.pager_off));
            assert!(section.contains(profile.config_entry));
            for command in profile.read_only {
                assert!(section.contains(&format!("`{command}`")));
            }

            if let Some(evidence) = &identity.evidence {
                assert!(!section.contains(evidence.as_str()));
            }
            for (keyword, _) in SIGNATURES {
                assert!(
                    !section.contains(keyword),
                    "section leaked keyword {keyword:?}"
                );
            }
        }
    }

    #[test]
    fn system_prompt_section_unknown() {
        let identity = DeviceIdentity::unknown();
        let section = system_prompt_section(&identity);

        assert!(section.contains("Device identity: unknown."));
        assert!(section.contains("run_command"));
        assert!(section.contains("agent.md"));
        assert!(section.contains("operator approval"));
        for candidate in candidate_probes(&identity) {
            assert!(section.contains(&format!("`{candidate}`")));
        }
        for (keyword, _) in SIGNATURES {
            assert!(
                !section.contains(keyword),
                "section leaked keyword {keyword:?}"
            );
        }
    }

    #[test]
    fn samples_round_trip() {
        for platform in [Platform::ShowCli, Platform::DisplayCli, Platform::Shell] {
            let probe = sample_probe_output(platform);
            let identity = from_probe_output(&probe).expect("probe sample matches");
            assert_eq!(identity.platform, Some(platform));
            assert_eq!(identity.confidence, Some(Confidence::High));
            assert_eq!(identity.method, Some(DetectionMethod::Probe));
            assert!(identity.version.is_some());

            let banner = sample_banner(platform);
            let identity = from_banner(&banner);
            assert_eq!(identity.platform, Some(platform));
            assert_eq!(identity.confidence, Some(Confidence::Medium));
            assert_eq!(identity.method, Some(DetectionMethod::Banner));
        }
    }

    #[test]
    fn unknown_identity_shape() {
        let identity = DeviceIdentity::unknown();
        assert_eq!(identity.platform, None);
        assert_eq!(identity.version, None);
        assert_eq!(identity.confidence, None);
        assert_eq!(identity.method, None);
        assert_eq!(identity.evidence, None);
        assert!(!identity.is_known());

        let known = from_banner(&sample_banner(Platform::Shell));
        assert!(known.is_known());
    }
}
