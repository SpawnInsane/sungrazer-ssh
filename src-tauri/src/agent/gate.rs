//! Runtime enforcement of `agent.md` version 2 policy.
//!
//! The parser in [`crate::agent_policy`] decides what the policy says; this
//! module turns those decisions into concrete call-site outcomes for the
//! in-app agent and the MCP server. Version 1 policies keep their original
//! behaviour: every new control here is gated on `policy.version() == 2`.
//!
//! Nothing in this module asks the model what the policy is. Every check is
//! evaluated in Rust before input reaches an SSH session, before a tool result
//! enters the model conversation, and before MCP returns data to a client.

use super::{APPROVAL_GRANT_TTL, APPROVAL_TIMEOUT, ApprovalDecision};
use crate::agent_identity::Platform;
use crate::agent_policy::{
    AgentPolicy, AgentTool, ApprovalScope, Decision, DecisionReason, EvaluationContext,
    PrivacyPolicy, SensitivityPolicy, Verdict,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;
use uuid::Uuid;

/// True for a version 2 policy. Version 1 keeps the original evaluator.
pub(crate) fn is_v2(policy: &AgentPolicy) -> bool {
    policy.version() == 2
}

/// Tool permission decision for version 2. Version 1 returns `None` so call
/// sites keep the historical `tools` list check and messages.
pub(crate) fn tool_decision(policy: &AgentPolicy, tool: AgentTool) -> Option<Decision> {
    if is_v2(policy) {
        Some(policy.evaluate_tool(tool))
    } else {
        None
    }
}

/// Command decision with the target platform supplied by runtime detection.
/// Version 1 ignores the platform, as it always has.
pub(crate) fn command_decision(
    policy: &AgentPolicy,
    command: &str,
    platform: Option<Platform>,
) -> Decision {
    policy.evaluate_command(command, &EvaluationContext::new(platform))
}

fn format_reasons<'a>(reasons: impl IntoIterator<Item = &'a DecisionReason>) -> String {
    reasons
        .into_iter()
        .map(|reason| format!("{} [{}]", reason.detail, reason.code))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Reasons that explain a denial, without the allow-path explanations that
/// `evaluate_command` records before the stricter gate fired.
fn informative_reasons(decision: &Decision) -> Vec<&DecisionReason> {
    let informative: Vec<&DecisionReason> = decision
        .reasons
        .iter()
        .filter(|reason| {
            !matches!(
                reason.code,
                "command_allow"
                    | "tool_allowed"
                    | "capability_allowed"
                    | "session_ok"
                    | "mcp_allowed"
            )
        })
        .collect();
    if informative.is_empty() {
        decision.reasons.iter().collect()
    } else {
        informative
    }
}

/// Human-readable denial for a version 2 decision, carrying every explaining
/// reason and its stable code.
pub(crate) fn denial_message(decision: &Decision) -> String {
    let reasons = informative_reasons(decision);
    let rendered = format_reasons(reasons);
    if rendered.is_empty() {
        "Blocked by policy.".to_string()
    } else {
        format!("Blocked by policy: {rendered}")
    }
}

/// Build the approval-card explanation from a version 2 decision. Returns
/// `(category, rule, reason)`.
pub(crate) fn approval_explanation(decision: &Decision) -> (String, Option<String>, String) {
    let category = decision
        .reasons
        .iter()
        .find(|reason| {
            reason.code.ends_with("_ask")
                || matches!(
                    reason.code,
                    "command_default" | "unknown_platform" | "unknown_classification"
                )
        })
        .or_else(|| decision.reasons.first())
        .map(|reason| reason.code.to_string())
        .unwrap_or_else(|| "policy_ask".to_string());
    let rule = decision
        .reasons
        .iter()
        .filter(|reason| {
            reason.code == "command_ask"
                || reason.code == "command_default"
                || reason.code.ends_with("_ask")
        })
        .filter_map(|reason| quoted(&reason.detail))
        .next();
    let reason = format_reasons(decision.reasons.iter());
    (category, rule, reason)
}

fn quoted(text: &str) -> Option<String> {
    let start = text.find('"')?;
    let rest = &text[start + 1..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

/// Session fan-out gate for version 2. Returns a denial message when the
/// requested targets violate `sessions.require_attachment`,
/// `sessions.allow_broadcast` or `sessions.max_targets`. Version 1 is left to
/// the historical target resolution.
pub(crate) fn session_denial(
    policy: &AgentPolicy,
    target_count: usize,
    broadcast: bool,
) -> Option<String> {
    if !is_v2(policy) {
        return None;
    }
    let decision = policy.evaluate_session_targets(target_count, broadcast);
    (decision.verdict == Verdict::Deny).then(|| denial_message(&decision))
}

/// MCP access gate. `shared_session` comes from the explicit-sharing hook;
/// the server calls this for every tool, not just `run_command`.
pub(crate) fn mcp_denial(policy: &AgentPolicy, shared_session: bool) -> Option<String> {
    if !is_v2(policy) {
        return None;
    }
    let decision = policy.evaluate_mcp(shared_session);
    (decision.verdict == Verdict::Deny).then(|| denial_message(&decision))
}

/// Whether `session` is explicitly shared with MCP clients. Missing or
/// non-SSH sessions fail closed.
pub(crate) fn mcp_session_shared(sessions: &crate::ssh::Sessions, session: Uuid) -> bool {
    sessions
        .agent_share(session)
        .map(|share| share.mcp)
        .unwrap_or(false)
}

/// Pending approval lifetime from the policy (`approvals.timeout_seconds`).
pub(crate) fn approval_timeout(policy: &AgentPolicy) -> Duration {
    if is_v2(policy) {
        Duration::from_secs(policy.approvals_policy().timeout_seconds as u64)
    } else {
        APPROVAL_TIMEOUT
    }
}

/// Remembered-grant lifetime from the policy (`approvals.max_lifetime_minutes`).
///
/// Version 1 keeps its original behaviour: only the 15 minute grant expires.
/// Version 2 caps every non-once grant at `max_lifetime_minutes`; the 15
/// minute grant is the smaller of 15 minutes and that cap.
pub(crate) fn grant_lifetime(
    policy: Option<&AgentPolicy>,
    decision: ApprovalDecision,
) -> Option<Duration> {
    let is_v2_policy = policy.is_some_and(is_v2);
    match decision {
        ApprovalDecision::RunOnce | ApprovalDecision::Deny => None,
        ApprovalDecision::AllowFor15Min => {
            if is_v2_policy {
                let cap = Duration::from_secs(
                    policy
                        .expect("v2 policy")
                        .approvals_policy()
                        .max_lifetime_minutes as u64
                        * 60,
                );
                Some(cap.min(APPROVAL_GRANT_TTL))
            } else {
                Some(APPROVAL_GRANT_TTL)
            }
        }
        ApprovalDecision::AllowForTask
        | ApprovalDecision::AllowForConversation
        | ApprovalDecision::AllowForSession => {
            if is_v2_policy {
                Some(Duration::from_secs(
                    policy
                        .expect("v2 policy")
                        .approvals_policy()
                        .max_lifetime_minutes as u64
                        * 60,
                ))
            } else {
                None
            }
        }
    }
}

/// Default scope of an approval when the operator makes no explicit scope
/// choice. Version 1 and unpinned policies keep the legacy "this run" session
/// grant.
pub(crate) fn default_approval_decision(policy: &AgentPolicy) -> ApprovalDecision {
    if is_v2(policy) {
        match policy.approvals_policy().default_scope {
            ApprovalScope::Once => ApprovalDecision::RunOnce,
            ApprovalScope::Session => ApprovalDecision::AllowForSession,
        }
    } else {
        ApprovalDecision::AllowForSession
    }
}

/// Capped size for one tool result handed back to the model or MCP client.
/// Version 2 uses `limits.max_output_bytes`; version 1 keeps 16 KiB.
pub(crate) fn max_output_bytes(policy: &AgentPolicy) -> usize {
    if is_v2(policy) {
        policy.limits_policy().max_output_bytes as usize
    } else {
        super::MAX_TOOL_RESULT_BYTES
    }
}

/// Commands allowed in one operator turn (`None` for version 1).
pub(crate) fn commands_per_turn(policy: &AgentPolicy) -> Option<usize> {
    is_v2(policy).then(|| policy.limits_policy().commands_per_turn as usize)
}

/// Commands allowed in a rolling minute (`None` for version 1).
pub(crate) fn commands_per_minute(policy: &AgentPolicy) -> Option<usize> {
    is_v2(policy).then(|| policy.limits_policy().commands_per_minute as usize)
}

/// Whether the provider endpoint stays on this computer. Loopback only;
/// RFC1918 addresses still leave the machine for another host.
pub(crate) fn destination_is_local(base_url: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(base_url.trim()) else {
        return false;
    };
    let Some(host) = url.host_str() else {
        return false;
    };
    let host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<IpAddr>()
        .is_ok_and(|address| address.is_loopback())
}

/// Privacy pipeline for version 2 policies. `hosted` is true when the output
/// leaves the computer (any non-loopback provider, or MCP).
#[derive(Clone, Debug)]
pub(crate) struct PrivacyGuard {
    policy: PrivacyPolicy,
    hosted: bool,
}

/// Result of running one tool output through the privacy pipeline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PreparedOutput {
    pub(crate) text: String,
    pub(crate) sensitive: bool,
    pub(crate) requires_approval: bool,
}

impl PrivacyGuard {
    pub(crate) fn for_provider(policy: &AgentPolicy, base_url: &str) -> Option<Self> {
        if !is_v2(policy) {
            return None;
        }
        Some(Self {
            policy: policy.privacy_policy(),
            hosted: !destination_is_local(base_url),
        })
    }

    /// MCP always sends to an external harness, so sensitive-preview approval
    /// applies there regardless of provider configuration.
    pub(crate) fn for_mcp(policy: &AgentPolicy) -> Option<Self> {
        if !is_v2(policy) {
            return None;
        }
        Some(Self {
            policy: policy.privacy_policy(),
            hosted: true,
        })
    }

    pub(crate) fn hosted(&self) -> bool {
        self.hosted
    }

    /// Apply redaction and anonymisation, and decide whether the operator must
    /// approve sending the sensitive result.
    pub(crate) fn prepare(&self, raw: &str) -> PreparedOutput {
        let redacted = redact_sensitive_text(raw);
        let sensitive = redacted != raw || contains_sensitive_keyword(raw);
        let mut text = raw.to_string();
        if self.policy.redact_secrets || self.policy.sensitive_output == SensitivityPolicy::Redact {
            text = redacted;
        }
        if self.policy.anonymize {
            text = anonymize_text(&text);
        }
        let requires_approval =
            sensitive && self.hosted && self.policy.sensitive_output == SensitivityPolicy::Ask;
        PreparedOutput {
            text,
            sensitive,
            requires_approval,
        }
    }
}

// ---------------------------------------------------------------------------
// Redaction
// ---------------------------------------------------------------------------

const SENSITIVE_KEYWORDS: &[&str] = &[
    "pre-shared-key",
    "pre_shared_key",
    "snmp-server community",
    "enable secret",
    "enable password",
    "key-string",
    "key_string",
    "private-key",
    "private_key",
    "api-key",
    "api_key",
    "access-token",
    "access_token",
    "auth-token",
    "auth_token",
    "authorization",
    "password",
    "passwd",
    "secret",
    "community",
    "bearer",
    "cipher",
    "apikey",
    "psk",
    "token",
];

const SECRET_TOKEN_PREFIXES: &[&str] = &[
    "sk-",
    "pk-",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "github_pat_",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "AKIA",
    "ASIA",
    "AIza",
];

fn sensitive_keyword_at(line: &str, keyword: &str) -> Option<usize> {
    let lower = line.to_ascii_lowercase();
    let mut from = 0usize;
    while let Some(found) = lower[from..].find(keyword) {
        let start = from + found;
        let end = start + keyword.len();
        // `_` and `-` separate identifier words, so `DB_PASSWORD` and
        // `x-api-key` still carry the keyword that introduces the secret.
        let before_ok = start == 0
            || !line[..start]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric());
        let after_ok = end == line.len()
            || !line[end..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
        if before_ok && after_ok {
            return Some(start);
        }
        from = start + 1;
    }
    None
}

fn detect_line_keyword(line: &str) -> Option<(&'static str, usize)> {
    if line.contains("PRIVATE KEY") {
        return Some(("private-key", 0));
    }
    for keyword in SENSITIVE_KEYWORDS {
        if let Some(start) = sensitive_keyword_at(line, keyword) {
            return Some((keyword, start));
        }
    }
    None
}

/// True when any line looks like it carries a secret value.
pub(crate) fn contains_sensitive_keyword(text: &str) -> bool {
    text.split('\n').any(|line| {
        let line = line.strip_suffix('\r').unwrap_or(line);
        detect_line_keyword(line).is_some()
    })
}

fn redact_line(line: &str) -> String {
    let Some((keyword, start)) = detect_line_keyword(line) else {
        return redact_line_tokens(line);
    };
    if keyword == "private-key" {
        return "[REDACTED PRIVATE KEY]".to_string();
    }
    // `Bearer <token>` and similar prefix keywords carry the value in the next
    // token without a separator; every other keyword is a key/value pair.
    let keyword_end = start + keyword.len();
    let rest = &line[keyword_end..];
    let trimmed_start = rest.len() - rest.trim_start().len();
    let mut cut = keyword_end;
    let after_ws = &rest[trimmed_start..];
    if after_ws.starts_with(':') || after_ws.starts_with('=') {
        cut = keyword_end + trimmed_start + 1;
    }
    let value = line[cut..].trim();
    if value.is_empty() || value == "[REDACTED]" {
        return redact_line_tokens(line);
    }
    let prefix = line[..cut].trim_end();
    format!("{prefix} [REDACTED]")
}

fn split_punctuation(token: &str) -> (&str, &str, &str) {
    let is_core = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '+' | '=');
    let Some(start) = token.find(is_core) else {
        return ("", token, "");
    };
    let Some(end) = token[start..].rfind(is_core).map(|i| start + i + 1) else {
        return ("", token, "");
    };
    (&token[..start], &token[start..end], &token[end..])
}

fn is_secret_token(core: &str) -> bool {
    if core.len() >= 10
        && SECRET_TOKEN_PREFIXES
            .iter()
            .any(|prefix| core.starts_with(prefix))
    {
        return true;
    }
    // JWT: three dot-separated segments, header starts with base64 `{"` (eyJ).
    if core.len() >= 20 && core.starts_with("eyJ") && core.matches('.').count() == 2 {
        return true;
    }
    // Long opaque hex or base64-ish blobs.
    if core.len() >= 32 && core.chars().all(|c| c.is_ascii_hexdigit()) {
        return true;
    }
    false
}

fn redact_token(token: &str) -> String {
    let (lead, core, trail) = split_punctuation(token);
    if is_secret_token(core) {
        format!("{lead}[REDACTED]{trail}")
    } else {
        token.to_string()
    }
}

fn redact_line_tokens(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while !rest.is_empty() {
        let ws_end = rest
            .find(|c: char| !c.is_whitespace())
            .unwrap_or(rest.len());
        out.push_str(&rest[..ws_end]);
        rest = &rest[ws_end..];
        if rest.is_empty() {
            break;
        }
        let token_end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        out.push_str(&redact_token(&rest[..token_end]));
        rest = &rest[token_end..];
    }
    out
}

/// Redact secret-looking values from terminal or command output. Pure and
/// deterministic: line endings and non-secret text are preserved.
pub(crate) fn redact_sensitive_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_private_key = false;
    for (index, raw_line) in text.split('\n').enumerate() {
        if index > 0 {
            out.push('\n');
        }
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let carriage = line.len() != raw_line.len();
        let cleaned = if in_private_key {
            if line.contains("PRIVATE KEY") && line.contains("END") {
                in_private_key = false;
            }
            "[REDACTED PRIVATE KEY]".to_string()
        } else if line.contains("PRIVATE KEY") && line.contains("BEGIN") {
            in_private_key = true;
            "[REDACTED PRIVATE KEY]".to_string()
        } else {
            redact_line(line)
        };
        out.push_str(&cleaned);
        if carriage {
            out.push('\r');
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Anonymisation
// ---------------------------------------------------------------------------

fn anonymize_core(core: &str) -> Option<&'static str> {
    if core.contains('@') && core.contains('.') && !core.starts_with('@') {
        return Some("<email>");
    }
    let lower = core.to_ascii_lowercase();
    if lower.matches(':').count() == 5 && lower.chars().all(|c| c.is_ascii_hexdigit() || c == ':')
        || lower.matches('-').count() == 5
            && lower.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
    {
        return Some("<mac>");
    }
    if let Ok(address) = core.parse::<Ipv4Addr>() {
        let _ = address;
        return Some("<ip>");
    }
    // IPv4 with a port, e.g. `192.0.2.10:22`.
    if let Some((host, port)) = core.rsplit_once(':')
        && !host.contains(':')
        && host.parse::<Ipv4Addr>().is_ok()
        && port.parse::<u16>().is_ok()
    {
        return Some("<ip>");
    }
    if core.contains(':') && core.parse::<Ipv6Addr>().is_ok() {
        return Some("<ipv6>");
    }
    None
}

fn anonymize_token(token: &str, replace_host: bool) -> (String, bool) {
    let (lead, core, trail) = split_punctuation(token);
    if replace_host && !core.is_empty() {
        return (format!("{lead}<host>{trail}"), false);
    }
    if let Some(replacement) = anonymize_core(core) {
        (format!("{lead}{replacement}{trail}"), false)
    } else {
        let lower = core.to_ascii_lowercase();
        let next_replaces_host = matches!(lower.as_str(), "hostname" | "sysname" | "host-name");
        (token.to_string(), next_replaces_host)
    }
}

/// Replace IP addresses, MAC addresses, emails and hostname assignments with
/// stable placeholders. Pure and deterministic.
pub(crate) fn anonymize_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for (index, raw_line) in text.split('\n').enumerate() {
        if index > 0 {
            out.push('\n');
        }
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let carriage = line.len() != raw_line.len();
        let mut rest = line;
        let mut replace_host = false;
        while !rest.is_empty() {
            let ws_end = rest
                .find(|c: char| !c.is_whitespace())
                .unwrap_or(rest.len());
            out.push_str(&rest[..ws_end]);
            rest = &rest[ws_end..];
            if rest.is_empty() {
                break;
            }
            let token_end = rest.find(char::is_whitespace).unwrap_or(rest.len());
            let token = &rest[..token_end];
            let (replacement, next) = anonymize_token(token, replace_host);
            out.push_str(&replacement);
            replace_host = next;
            rest = &rest[token_end..];
        }
        if carriage {
            out.push('\r');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_policy::AgentPolicy;

    fn v2_policy(extra: &str) -> AgentPolicy {
        let text = format!(
            "---\nversion: 2\nautonomy: confirm\ntools:\n  read_terminal: allow\n  device_identity: allow\n  run_command: allow\ncommands:\n  default: ask\n  allow:\n    - \"show *\"\n{extra}---\nBody.\n"
        );
        AgentPolicy::parse(&text).expect("valid v2 policy")
    }

    fn v1_policy() -> AgentPolicy {
        AgentPolicy::parse(
            "---\nversion: 1\nautonomy: confirm\ntools: [read_terminal, run_command]\ncommands:\n  allow: [\"show *\"]\n---\nBody.\n",
        )
        .unwrap()
    }

    #[test]
    fn version_one_policies_keep_the_legacy_paths() {
        let policy = v1_policy();
        assert!(!is_v2(&policy));
        assert!(tool_decision(&policy, AgentTool::RunCommand).is_none());
        assert!(session_denial(&policy, 32, true).is_none());
        assert!(mcp_denial(&policy, false).is_none());
        assert_eq!(approval_timeout(&policy), APPROVAL_TIMEOUT);
        assert_eq!(
            grant_lifetime(Some(&policy), ApprovalDecision::AllowFor15Min),
            Some(APPROVAL_GRANT_TTL)
        );
        assert_eq!(
            grant_lifetime(Some(&policy), ApprovalDecision::AllowForSession),
            None
        );
        assert_eq!(
            default_approval_decision(&policy),
            ApprovalDecision::AllowForSession
        );
        assert_eq!(max_output_bytes(&policy), 16 * 1024);
        assert!(commands_per_minute(&policy).is_none());
        assert!(PrivacyGuard::for_provider(&policy, "https://example.test/v1").is_none());
    }

    #[test]
    fn command_decision_is_platform_aware_in_version_two() {
        let policy = v2_policy("");
        let unknown = command_decision(&policy, "show version", None);
        assert_eq!(unknown.verdict, Verdict::Ask);
        assert!(unknown.has_reason("unknown_platform"));
        let show = command_decision(&policy, "show version", Some(Platform::ShowCli));
        assert_eq!(show.verdict, Verdict::Allow);
        assert!(show.has_reason("command_allow"));
    }

    #[test]
    fn denial_message_carries_the_deciding_reasons() {
        let policy = v2_policy("");
        let decision = command_decision(&policy, "rm -rf /", Some(Platform::Shell));
        assert_eq!(decision.verdict, Verdict::Deny);
        let message = denial_message(&decision);
        assert!(message.starts_with("Blocked by policy: "), "{message}");
        assert!(message.contains("destructive"), "{message}");
        assert!(message.contains("[capability_denied]"), "{message}");
    }

    #[test]
    fn approval_explanation_exposes_category_rule_and_reason() {
        let policy = v2_policy("");
        let decision = command_decision(&policy, "set hostname x", Some(Platform::ShowCli));
        assert_eq!(decision.verdict, Verdict::Ask);
        let (category, _rule, reason) = approval_explanation(&decision);
        assert!(
            category.ends_with("_ask") || category == "command_default",
            "{category}"
        );
        assert!(
            reason.contains("[command_ask]") || reason.contains("[capability_ask]"),
            "{reason}"
        );
    }

    #[test]
    fn session_limits_are_enforced_only_for_version_two() {
        let policy = v2_policy("");
        // Default: single target, no broadcast.
        assert!(session_denial(&policy, 1, false).is_none());
        let broadcast = session_denial(&policy, 2, true).expect("broadcast denied");
        assert!(broadcast.contains("session_broadcast"), "{broadcast}");
        let too_many = session_denial(&policy, 2, false).expect("max targets denied");
        assert!(too_many.contains("session_max_targets"), "{too_many}");

        let relaxed = v2_policy("sessions:\n  allow_broadcast: true\n  max_targets: 4\n");
        assert!(session_denial(&relaxed, 4, true).is_none());
        let over = session_denial(&relaxed, 5, true).expect("still capped at four");
        assert!(over.contains("session_max_targets"), "{over}");
    }

    #[test]
    fn mcp_gate_honours_enabled_and_shared_sessions() {
        let policy = v2_policy("");
        let not_shared = mcp_denial(&policy, false).expect("shared-only denies");
        assert!(not_shared.contains("mcp_shared_only"), "{not_shared}");
        assert!(mcp_denial(&policy, true).is_none());

        let disabled = v2_policy("mcp:\n  enabled: false\n");
        let message = mcp_denial(&disabled, true).expect("disabled denies");
        assert!(message.contains("mcp_disabled"), "{message}");

        let permissive = v2_policy("mcp:\n  shared_sessions_only: false\n");
        assert!(mcp_denial(&permissive, false).is_none());
    }

    #[test]
    fn approval_timeout_and_grant_lifetimes_follow_the_policy() {
        let policy = v2_policy("approvals:\n  timeout_seconds: 300\n  max_lifetime_minutes: 10\n");
        assert_eq!(approval_timeout(&policy), Duration::from_secs(300));
        assert_eq!(
            grant_lifetime(Some(&policy), ApprovalDecision::AllowFor15Min),
            Some(Duration::from_secs(600)),
            "the 15 minute choice is capped by max_lifetime_minutes"
        );
        assert_eq!(
            grant_lifetime(Some(&policy), ApprovalDecision::AllowForSession),
            Some(Duration::from_secs(600))
        );
        assert_eq!(
            grant_lifetime(Some(&policy), ApprovalDecision::AllowForTask),
            Some(Duration::from_secs(600))
        );
        assert_eq!(
            grant_lifetime(Some(&policy), ApprovalDecision::RunOnce),
            None
        );

        let generous = v2_policy("approvals:\n  max_lifetime_minutes: 30\n");
        assert_eq!(
            grant_lifetime(Some(&generous), ApprovalDecision::AllowFor15Min),
            Some(APPROVAL_GRANT_TTL)
        );
        assert_eq!(
            grant_lifetime(Some(&generous), ApprovalDecision::AllowForSession),
            Some(Duration::from_secs(30 * 60))
        );
    }

    #[test]
    fn default_scope_maps_to_the_default_approval_decision() {
        let once = v2_policy("");
        assert_eq!(default_approval_decision(&once), ApprovalDecision::RunOnce);
        let session = v2_policy("approvals:\n  default_scope: session\n");
        assert_eq!(
            default_approval_decision(&session),
            ApprovalDecision::AllowForSession
        );
    }

    #[test]
    fn local_provider_destination_is_loopback_only() {
        assert!(destination_is_local("http://127.0.0.1:11434/v1"));
        assert!(destination_is_local("http://localhost:8080/v1"));
        assert!(destination_is_local("http://[::1]:8080/v1"));
        assert!(!destination_is_local("https://api.example.com/v1"));
        assert!(!destination_is_local("http://192.168.1.10:8080/v1"));
        assert!(!destination_is_local("http://10.0.0.5/v1"));
        // A DNS name starting with `127.` is not loopback.
        assert!(!destination_is_local("https://127.example.com/v1"));
        assert!(!destination_is_local("http://127.0.0.1.example.com/v1"));
        // Userinfo and backslash authority tricks must not look local.
        assert!(!destination_is_local("https://127.0.0.1@example.com/v1"));
        // The request URL parser treats the backslash as a path separator, so
        // the request really does go to loopback; classifying it as local
        // matches what the HTTP client will connect to.
        assert!(destination_is_local("http://127.0.0.1\\@example.com/v1"));
        assert!(destination_is_local("http://[0:0:0:0:0:0:0:1]:8080/v1"));
    }

    #[test]
    fn credential_keywords_after_identifier_separators_are_redacted() {
        let text = "DB_PASSWORD=hunter2\nrefresh_token=tok123\nx-api-key=key456\n";
        let redacted = redact_sensitive_text(text);
        assert!(redacted.contains("DB_PASSWORD= [REDACTED]"), "{redacted}");
        assert!(
            redacted.contains("refresh_token= [REDACTED]"),
            "{redacted}"
        );
        assert!(redacted.contains("x-api-key= [REDACTED]"), "{redacted}");
        for secret in ["hunter2", "tok123", "key456"] {
            assert!(!redacted.contains(secret), "{redacted}");
        }
        assert!(contains_sensitive_keyword(text));

        let policy = v2_policy(
            "privacy:\n  redact_secrets: true\n  sensitive_output: ask\n  anonymize: false\n",
        );
        let guard = PrivacyGuard::for_provider(&policy, "https://api.example.com").unwrap();
        let prepared = guard.prepare(text);
        assert!(prepared.sensitive);
        assert!(prepared.requires_approval);
        assert!(!prepared.text.contains("hunter2"), "{}", prepared.text);
        assert!(!prepared.text.contains("tok123"), "{}", prepared.text);
        assert!(!prepared.text.contains("key456"), "{}", prepared.text);
    }

    #[test]
    fn version_two_limits_come_from_the_policy() {
        let policy = v2_policy(
            "limits:\n  commands_per_turn: 7\n  commands_per_minute: 9\n  max_output_bytes: 512\n",
        );
        assert_eq!(commands_per_turn(&policy), Some(7));
        assert_eq!(commands_per_minute(&policy), Some(9));
        assert_eq!(max_output_bytes(&policy), 512);
    }

    #[test]
    fn policy_defaults_apply_to_version_two_limits_and_privacy() {
        let policy = v2_policy("");
        assert_eq!(commands_per_turn(&policy), Some(20));
        assert_eq!(commands_per_minute(&policy), Some(30));
        assert_eq!(max_output_bytes(&policy), 16 * 1024);
        assert!(PrivacyGuard::for_provider(&policy, "http://127.0.0.1:11434").is_some());
        assert!(PrivacyGuard::for_provider(&policy, "https://api.example.com").is_some());
    }

    #[test]
    fn secrets_are_redacted_line_style_and_token_style() {
        let text = "hostname R1\nusername admin password 0 s3cret\nsnmp-server community public RO\nAuthorization: Bearer abc.def.ghi\napi_key = sk-1234567890abcdef\ntoken: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature\nplain text stays\n";
        let redacted = redact_sensitive_text(text);
        assert!(
            redacted.contains("username admin password [REDACTED]"),
            "{redacted}"
        );
        assert!(
            redacted.contains("snmp-server community [REDACTED]"),
            "{redacted}"
        );
        assert!(redacted.contains("Authorization: [REDACTED]"), "{redacted}");
        assert!(!redacted.contains("s3cret"), "{redacted}");
        assert!(!redacted.contains("abc.def.ghi"), "{redacted}");
        assert!(!redacted.contains("sk-1234567890abcdef"), "{redacted}");
        assert!(!redacted.contains("eyJhbGciOiJIUzI1NiJ9"), "{redacted}");
        assert!(redacted.contains("plain text stays"), "{redacted}");
        assert!(redacted.contains("hostname R1"), "{redacted}");
    }

    #[test]
    fn private_key_blocks_are_redacted_as_a_unit() {
        let text = "before\n-----BEGIN OPENSSH PRIVATE KEY-----\nbm9uLXNlY3JldA==\n-----END OPENSSH PRIVATE KEY-----\nafter\n";
        let redacted = redact_sensitive_text(text);
        assert!(!redacted.contains("bm9uLXNlY3JldA=="), "{redacted}");
        assert_eq!(redacted.matches("[REDACTED PRIVATE KEY]").count(), 3);
        assert!(redacted.contains("before"));
        assert!(redacted.contains("after"));
    }

    #[test]
    fn anonymisation_replaces_network_identifiers_and_hostname_assignments() {
        let text = "hostname Edge-Router\npeer 192.0.2.10 port 22\nip 2001:db8::1\nmac aa:bb:cc:dd:ee:ff\nmail ops@example.com\nplain 1.2.3.4.5 stays\n";
        let anonymous = anonymize_text(text);
        assert!(anonymous.contains("hostname <host>"), "{anonymous}");
        assert!(anonymous.contains("peer <ip> port 22"), "{anonymous}");
        assert!(anonymous.contains("ip <ipv6>"), "{anonymous}");
        assert!(anonymous.contains("mac <mac>"), "{anonymous}");
        assert!(anonymous.contains("mail <email>"), "{anonymous}");
        assert!(anonymous.contains("plain 1.2.3.4.5 stays"), "{anonymous}");
        assert!(!anonymous.contains("192.0.2.10"));
        assert!(!anonymous.contains("Edge-Router"));
    }

    #[test]
    fn privacy_guard_applies_policy_and_destination_scope() {
        let redact = v2_policy(
            "privacy:\n  redact_secrets: true\n  sensitive_output: redact\n  anonymize: true\n",
        );
        let guard = PrivacyGuard::for_provider(&redact, "https://api.example.com").unwrap();
        let prepared = guard.prepare("password hunter2\npeer 192.0.2.1\n");
        assert!(prepared.sensitive);
        assert!(!prepared.requires_approval);
        assert!(
            prepared.text.contains("password [REDACTED]"),
            "{}",
            prepared.text
        );
        assert!(prepared.text.contains("peer <ip>"), "{}", prepared.text);
        assert!(!prepared.text.contains("hunter2"));

        let ask = v2_policy(
            "privacy:\n  redact_secrets: true\n  sensitive_output: ask\n  anonymize: false\n",
        );
        let hosted = PrivacyGuard::for_provider(&ask, "https://api.example.com").unwrap();
        let prepared = hosted.prepare("password hunter2\n");
        assert!(prepared.requires_approval);
        assert!(prepared.text.contains("password [REDACTED]"));
        let local = PrivacyGuard::for_provider(&ask, "http://127.0.0.1:11434/v1").unwrap();
        assert!(!local.prepare("password hunter2\n").requires_approval);
        // Setting authorization is about leaving the computer; local output
        // keeps the configured transform but does not pause for approval.
        assert!(
            local
                .prepare("password hunter2\n")
                .text
                .contains("[REDACTED]")
        );

        let benign = guard.prepare("interface up\n");
        assert!(!benign.sensitive);
        assert!(!benign.requires_approval);
        assert_eq!(benign.text, "interface up\n");
    }

    #[test]
    fn sensitive_output_redact_forces_redaction_even_when_toggle_is_off() {
        let policy = v2_policy(
            "privacy:\n  redact_secrets: false\n  sensitive_output: redact\n  anonymize: false\n",
        );
        let guard = PrivacyGuard::for_provider(&policy, "https://api.example.com").unwrap();
        let prepared = guard.prepare("password hunter2\nplain\n");
        assert!(prepared.sensitive);
        assert!(
            prepared.text.contains("password [REDACTED]"),
            "{}",
            prepared.text
        );
        assert!(!prepared.text.contains("hunter2"));
    }

    #[test]
    fn sensitive_output_allow_keeps_secrets_but_still_anonymises_if_configured() {
        let policy = v2_policy(
            "privacy:\n  redact_secrets: false\n  sensitive_output: allow\n  anonymize: true\n",
        );
        let guard = PrivacyGuard::for_provider(&policy, "https://api.example.com").unwrap();
        let prepared = guard.prepare("password hunter2 peer 192.0.2.1\n");
        assert!(prepared.sensitive);
        assert!(!prepared.requires_approval);
        assert!(prepared.text.contains("hunter2"));
        assert!(prepared.text.contains("peer <ip>"));
    }
}
