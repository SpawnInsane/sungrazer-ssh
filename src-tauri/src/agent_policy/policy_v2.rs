//! Strict `agent.md` version 2 schema, conservative evaluation and simulator
//! reporting.
//!
//! Version 1 files keep the original parser and evaluator. Version 2 extends
//! the schema with per-tool permissions, capability gates, session and approval
//! controls, limits, privacy, MCP, audit and usage budgets. Every field is
//! validated strictly: unknown keys, wrong value types, out-of-range numbers
//! and unsafe values are parse errors carrying a line number.

use super::classify::{Capability, Classification, ClassificationStatus, classify_command};
use super::{
    AgentPolicy, AgentTool, Autonomy, CommandVerdict, FmLine, PolicyError, Refusal, glob_match,
    guard_allows, normalize_command, parse_list_items, parse_pattern_list, parse_scalar, split_key,
};
use crate::agent_identity::Platform;
use serde::Serialize;
use std::collections::HashSet;

const MAX_TARGETS: u32 = 32;
const MIN_TIMEOUT_SECONDS: u32 = 5;
const MAX_TIMEOUT_SECONDS: u32 = 600;
const MIN_LIFETIME_MINUTES: u32 = 1;
const MAX_LIFETIME_MINUTES: u32 = 1440;
const MIN_COMMANDS_PER_TURN: u32 = 1;
const MAX_COMMANDS_PER_TURN: u32 = 500;
const MIN_COMMANDS_PER_MINUTE: u32 = 1;
const MAX_COMMANDS_PER_MINUTE: u32 = 600;
const MIN_OUTPUT_BYTES: u32 = 256;
const MAX_OUTPUT_BYTES: u32 = 1_048_576;
const MAX_COST_USD: f64 = 1_000_000_000.0;
const MAX_TOKENS_PER_TURN: u32 = 10_000_000;
const MAX_REQUESTS_PER_TURN: u32 = 10_000;
const MIN_CONCURRENT_SESSIONS: u32 = 1;
const MAX_CONCURRENT_SESSIONS: u32 = 32;
pub(crate) const DEFAULT_MAX_CONCURRENT_SESSIONS: usize = 1;

// ---------------------------------------------------------------------------
// Typed schema
// ---------------------------------------------------------------------------

/// Per-action permission used by tools, capabilities and the command default.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Permission {
    Allow,
    Ask,
    Deny,
}

impl Permission {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Permission::Allow => "allow",
            Permission::Ask => "ask",
            Permission::Deny => "deny",
        }
    }

    pub(crate) fn parse(raw: &str) -> Option<Permission> {
        match raw {
            "allow" => Some(Permission::Allow),
            "ask" => Some(Permission::Ask),
            "deny" => Some(Permission::Deny),
            _ => None,
        }
    }

    fn verdict(self) -> Verdict {
        match self {
            Permission::Allow => Verdict::Allow,
            Permission::Ask => Verdict::Ask,
            Permission::Deny => Verdict::Deny,
        }
    }

    fn severity(self) -> u8 {
        match self {
            Permission::Allow => 0,
            Permission::Ask => 1,
            Permission::Deny => 2,
        }
    }
}

/// Outcome of a policy evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Verdict {
    Allow,
    Ask,
    Deny,
}

impl Verdict {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Verdict::Allow => "allow",
            Verdict::Ask => "ask",
            Verdict::Deny => "deny",
        }
    }

    fn severity(self) -> u8 {
        match self {
            Verdict::Allow => 0,
            Verdict::Ask => 1,
            Verdict::Deny => 2,
        }
    }

    fn strictest(self, other: Verdict) -> Verdict {
        if other.severity() > self.severity() {
            other
        } else {
            self
        }
    }
}

/// One explainable reason behind a decision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct DecisionReason {
    pub(crate) code: &'static str,
    pub(crate) detail: String,
}

impl DecisionReason {
    fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

/// A full, explainable evaluation result for the simulator and call sites.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Decision {
    pub(crate) verdict: Verdict,
    pub(crate) reasons: Vec<DecisionReason>,
    pub(crate) capabilities: Vec<Capability>,
    pub(crate) classification: ClassificationStatus,
    pub(crate) platform: Option<Platform>,
    pub(crate) tool: Option<String>,
    pub(crate) command: Option<String>,
}

impl Decision {
    fn bare(verdict: Verdict) -> Self {
        Self {
            verdict,
            reasons: Vec::new(),
            capabilities: Vec::new(),
            classification: ClassificationStatus::Known,
            platform: None,
            tool: None,
            command: None,
        }
    }

    pub(crate) fn allows_auto_run(&self) -> bool {
        self.verdict == Verdict::Allow
    }

    pub(crate) fn requires_approval(&self) -> bool {
        self.verdict == Verdict::Ask
    }

    pub(crate) fn is_denied(&self) -> bool {
        self.verdict == Verdict::Deny
    }

    pub(crate) fn has_reason(&self, code: &str) -> bool {
        self.reasons.iter().any(|reason| reason.code == code)
    }
}

/// Context supplied by the caller when evaluating a command.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct EvaluationContext {
    /// Detected or operator-selected platform. `None` means unknown, which can
    /// never auto-run a command.
    pub platform: Option<Platform>,
}

impl EvaluationContext {
    pub(crate) fn new(platform: Option<Platform>) -> Self {
        Self { platform }
    }

    pub(crate) fn with_platform(platform: Platform) -> Self {
        Self {
            platform: Some(platform),
        }
    }
}

/// Per-tool permissions. Unspecified tools keep conservative defaults.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ToolsPolicy {
    pub read_terminal: Permission,
    pub device_identity: Permission,
    pub run_command: Permission,
}

impl Default for ToolsPolicy {
    fn default() -> Self {
        Self {
            read_terminal: Permission::Allow,
            device_identity: Permission::Allow,
            run_command: Permission::Deny,
        }
    }
}

impl ToolsPolicy {
    fn permission(&self, tool: AgentTool) -> Permission {
        match tool {
            AgentTool::ReadTerminal => self.read_terminal,
            AgentTool::DeviceIdentity => self.device_identity,
            AgentTool::RunCommand => self.run_command,
        }
    }

    fn set(&mut self, tool: AgentTool, permission: Permission) {
        match tool {
            AgentTool::ReadTerminal => self.read_terminal = permission,
            AgentTool::DeviceIdentity => self.device_identity = permission,
            AgentTool::RunCommand => self.run_command = permission,
        }
    }
}

/// One permission per classified capability.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CapabilitiesPolicy {
    pub diagnostics: Permission,
    pub configuration_read: Permission,
    pub configuration_write: Permission,
    pub filesystem_read: Permission,
    pub filesystem_write: Permission,
    pub service_control: Permission,
    pub destructive: Permission,
}

impl Default for CapabilitiesPolicy {
    fn default() -> Self {
        Self {
            diagnostics: Permission::Allow,
            configuration_read: Permission::Allow,
            configuration_write: Permission::Ask,
            filesystem_read: Permission::Allow,
            filesystem_write: Permission::Ask,
            service_control: Permission::Ask,
            destructive: Permission::Deny,
        }
    }
}

impl CapabilitiesPolicy {
    pub(crate) fn permission(&self, capability: Capability) -> Permission {
        match capability {
            Capability::Diagnostics => self.diagnostics,
            Capability::ConfigurationRead => self.configuration_read,
            Capability::ConfigurationWrite => self.configuration_write,
            Capability::FilesystemRead => self.filesystem_read,
            Capability::FilesystemWrite => self.filesystem_write,
            Capability::ServiceControl => self.service_control,
            Capability::Destructive => self.destructive,
        }
    }

    fn set(&mut self, capability: Capability, permission: Permission) {
        match capability {
            Capability::Diagnostics => self.diagnostics = permission,
            Capability::ConfigurationRead => self.configuration_read = permission,
            Capability::ConfigurationWrite => self.configuration_write = permission,
            Capability::FilesystemRead => self.filesystem_read = permission,
            Capability::FilesystemWrite => self.filesystem_write = permission,
            Capability::ServiceControl => self.service_control = permission,
            Capability::Destructive => self.destructive = permission,
        }
    }
}

/// Command pattern lists plus the fallback for unmatched commands.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CommandsPolicy {
    pub default: Permission,
    pub allow: Vec<String>,
    pub ask: Vec<String>,
    pub deny: Vec<String>,
}

impl Default for CommandsPolicy {
    fn default() -> Self {
        Self {
            default: Permission::Deny,
            allow: Vec::new(),
            ask: Vec::new(),
            deny: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SessionsPolicy {
    pub require_attachment: bool,
    pub allow_broadcast: bool,
    pub max_targets: u32,
}

impl Default for SessionsPolicy {
    fn default() -> Self {
        Self {
            require_attachment: true,
            allow_broadcast: false,
            max_targets: 1,
        }
    }
}

/// Scope of an operator approval when no explicit choice is made.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum ApprovalScope {
    Once,
    Session,
}

impl ApprovalScope {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            ApprovalScope::Once => "once",
            ApprovalScope::Session => "session",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ApprovalsPolicy {
    pub default_scope: ApprovalScope,
    pub timeout_seconds: u32,
    pub max_lifetime_minutes: u32,
    pub share_between_agents: bool,
}

impl Default for ApprovalsPolicy {
    fn default() -> Self {
        Self {
            default_scope: ApprovalScope::Once,
            timeout_seconds: 120,
            max_lifetime_minutes: 30,
            share_between_agents: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LimitsPolicy {
    pub commands_per_turn: u32,
    pub commands_per_minute: u32,
    pub max_output_bytes: u32,
}

impl Default for LimitsPolicy {
    fn default() -> Self {
        Self {
            commands_per_turn: 20,
            commands_per_minute: 30,
            max_output_bytes: 16 * 1024,
        }
    }
}

/// How sensitive command output should be handled.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum SensitivityPolicy {
    Allow,
    Ask,
    Redact,
}

impl SensitivityPolicy {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            SensitivityPolicy::Allow => "allow",
            SensitivityPolicy::Ask => "ask",
            SensitivityPolicy::Redact => "redact",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PrivacyPolicy {
    pub redact_secrets: bool,
    pub sensitive_output: SensitivityPolicy,
    pub anonymize: bool,
}

impl Default for PrivacyPolicy {
    fn default() -> Self {
        Self {
            redact_secrets: true,
            sensitive_output: SensitivityPolicy::Redact,
            anonymize: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct McpPolicy {
    pub enabled: bool,
    pub shared_sessions_only: bool,
}

impl Default for McpPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            shared_sessions_only: true,
        }
    }
}

/// Policy for agent-managed saved-device connections. Missing permissions
/// default to deny, and the section itself being absent means no connections
/// are allowed at all.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ConnectionsPolicy {
    pub list_devices: Permission,
    pub open_session: Permission,
    pub close_session: Permission,
    pub reconnect_session: Permission,
    pub max_concurrent_sessions: usize,
    pub agent_owned_only: bool,
}

impl Default for ConnectionsPolicy {
    fn default() -> Self {
        Self {
            list_devices: Permission::Deny,
            open_session: Permission::Deny,
            close_session: Permission::Deny,
            reconnect_session: Permission::Deny,
            max_concurrent_sessions: DEFAULT_MAX_CONCURRENT_SESSIONS,
            agent_owned_only: true,
        }
    }
}

impl ConnectionsPolicy {
    pub(crate) fn permission(&self, action: &str) -> Option<Permission> {
        match action {
            "list_devices" => Some(self.list_devices),
            "open_session" => Some(self.open_session),
            "close_session" => Some(self.close_session),
            "reconnect_session" => Some(self.reconnect_session),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AuditPolicy {
    pub enabled: bool,
    pub record_output: bool,
}

impl Default for AuditPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            record_output: false,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct UsageLimits {
    pub max_cost_per_turn: Option<f64>,
    pub max_cost_per_conversation: Option<f64>,
    pub max_cost_per_day: Option<f64>,
    pub max_cost_per_month: Option<f64>,
    pub max_tokens_per_turn: Option<u32>,
    pub max_requests_per_turn: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct UsageWarnings {
    pub remaining_percent: Option<u32>,
    pub remaining_credit: Option<f64>,
}

impl Default for UsageWarnings {
    fn default() -> Self {
        Self {
            remaining_percent: Some(20),
            remaining_credit: None,
        }
    }
}

/// Action taken when a spending limit is exceeded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum BudgetExceededAction {
    Stop,
}

/// Action taken when usage data is unavailable but a limit may apply.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum UsageUnavailableAction {
    Ask,
    Stop,
}

impl UsageUnavailableAction {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            UsageUnavailableAction::Ask => "ask",
            UsageUnavailableAction::Stop => "stop",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct UsagePolicy {
    pub tracking: bool,
    pub limits: UsageLimits,
    pub warnings: UsageWarnings,
    pub on_budget_exceeded: BudgetExceededAction,
    pub on_usage_unavailable: UsageUnavailableAction,
}

impl Default for UsagePolicy {
    fn default() -> Self {
        Self {
            tracking: true,
            limits: UsageLimits::default(),
            warnings: UsageWarnings::default(),
            on_budget_exceeded: BudgetExceededAction::Stop,
            on_usage_unavailable: UsageUnavailableAction::Stop,
        }
    }
}

/// The validated version 2 policy.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct V2Policy {
    pub(super) autonomy: Autonomy,
    pub(super) tools: ToolsPolicy,
    pub(super) capabilities: CapabilitiesPolicy,
    pub(super) commands: CommandsPolicy,
    pub(super) sessions: SessionsPolicy,
    pub(super) approvals: ApprovalsPolicy,
    pub(super) limits: LimitsPolicy,
    pub(super) privacy: PrivacyPolicy,
    pub(super) mcp: McpPolicy,
    pub(super) connections: Option<ConnectionsPolicy>,
    pub(super) audit: AuditPolicy,
    pub(super) usage: UsagePolicy,
}

impl V2Policy {
    fn from_v1(policy: &AgentPolicy) -> Self {
        let mut tools = ToolsPolicy {
            read_terminal: Permission::Deny,
            device_identity: Permission::Deny,
            run_command: Permission::Deny,
        };
        for tool in policy.tools() {
            tools.set(*tool, Permission::Allow);
        }
        let commands = CommandsPolicy {
            default: match policy.autonomy() {
                Autonomy::Confirm => Permission::Ask,
                Autonomy::ReadOnly | Autonomy::Auto => Permission::Deny,
            },
            allow: policy.allow().to_vec(),
            ask: policy.ask().to_vec(),
            deny: policy.deny().to_vec(),
        };
        Self {
            autonomy: policy.autonomy(),
            tools,
            capabilities: CapabilitiesPolicy::default(),
            commands,
            sessions: SessionsPolicy::default(),
            approvals: ApprovalsPolicy::default(),
            limits: LimitsPolicy::default(),
            privacy: PrivacyPolicy::default(),
            mcp: McpPolicy::default(),
            connections: None,
            audit: AuditPolicy::default(),
            usage: UsagePolicy::default(),
        }
    }

    /// Tools exposed to the existing v1 call sites: the two in-app model tools
    /// whose permissions are not deny. `device_identity` is exposed through the
    /// typed `tools_policy()`/report API for the v2 integration.
    pub(super) fn legacy_tools(&self) -> Vec<AgentTool> {
        let mut tools = Vec::new();
        if self.tools.read_terminal != Permission::Deny {
            tools.push(AgentTool::ReadTerminal);
        }
        if self.tools.run_command != Permission::Deny {
            tools.push(AgentTool::RunCommand);
        }
        tools
    }

    pub(crate) fn evaluate_tool(&self, tool: AgentTool) -> Decision {
        let permission = self.tools.permission(tool);
        let mut decision = Decision::bare(permission.verdict());
        decision.tool = Some(tool.as_str().to_string());
        let code = match permission {
            Permission::Allow => "tool_allowed",
            Permission::Ask => "tool_ask",
            Permission::Deny => "tool_denied",
        };
        decision.reasons.push(DecisionReason::new(
            code,
            format!("{} is set to {}.", tool.as_str(), permission.as_str()),
        ));
        if permission == Permission::Ask && self.autonomy == Autonomy::ReadOnly {
            decision.verdict = Verdict::Deny;
            decision.reasons.push(DecisionReason::new(
                "autonomy_read_only",
                "Read-only autonomy does not allow approval prompts.",
            ));
        }
        decision
    }

    pub(crate) fn evaluate_command(&self, command: &str, ctx: &EvaluationContext) -> Decision {
        let Some(normalised) = normalize_command(command) else {
            let mut decision = Decision::bare(Verdict::Deny);
            decision.command = Some(command.to_string());
            decision.platform = ctx.platform;
            decision.reasons.push(DecisionReason::new(
                "invalid_command",
                "The command is empty, too long, or contains control characters.",
            ));
            return decision;
        };

        let classification: Classification = classify_command(&normalised, ctx.platform);
        let mut decision = Decision {
            verdict: Verdict::Allow,
            reasons: Vec::new(),
            capabilities: classification.capabilities.clone(),
            classification: classification.status,
            platform: ctx.platform,
            tool: Some(AgentTool::RunCommand.as_str().to_string()),
            command: Some(command.to_string()),
        };

        // Explicit command deny always wins, before tool permissions,
        // capabilities or autonomy.
        if let Some(pattern) = self
            .commands
            .deny
            .iter()
            .find(|pattern| glob_match(pattern, &normalised))
        {
            decision.verdict = Verdict::Deny;
            decision.reasons.push(DecisionReason::new(
                "command_deny",
                format!("Matched deny pattern \"{pattern}\"."),
            ));
            return decision;
        }

        match self.tools.run_command {
            Permission::Deny => {
                decision.verdict = Verdict::Deny;
                decision.reasons.push(DecisionReason::new(
                    "tool_denied",
                    "run_command is set to deny.",
                ));
                return decision;
            }
            Permission::Ask => {
                decision.verdict = decision.verdict.strictest(Verdict::Ask);
                decision.reasons.push(DecisionReason::new(
                    "tool_ask",
                    "run_command is set to ask.",
                ));
            }
            Permission::Allow => {
                decision.reasons.push(DecisionReason::new(
                    "tool_allowed",
                    "run_command is set to allow.",
                ));
            }
        }

        let ask_matches: Vec<&String> = self
            .commands
            .ask
            .iter()
            .filter(|pattern| glob_match(pattern, &normalised))
            .collect();
        if !ask_matches.is_empty() {
            if !ask_matches
                .iter()
                .any(|pattern| guard_allows(pattern, &normalised))
            {
                decision.verdict = Verdict::Deny;
                decision.reasons.push(DecisionReason::new(
                    "compound_syntax",
                    format!(
                        "The command contains compound syntax that the ask rule \"{}\" does not permit.",
                        ask_matches[0]
                    ),
                ));
                return decision;
            }
            decision.verdict = decision.verdict.strictest(Verdict::Ask);
            decision.reasons.push(DecisionReason::new(
                "command_ask",
                format!("Matched ask pattern \"{}\".", ask_matches[0]),
            ));
        } else {
            let allow_matches: Vec<&String> = self
                .commands
                .allow
                .iter()
                .filter(|pattern| glob_match(pattern, &normalised))
                .collect();
            if !allow_matches.is_empty() {
                if !allow_matches
                    .iter()
                    .any(|pattern| guard_allows(pattern, &normalised))
                {
                    decision.verdict = Verdict::Deny;
                    decision.reasons.push(DecisionReason::new(
                        "compound_syntax",
                        format!(
                            "The command contains compound syntax that the allow rule \"{}\" does not permit.",
                            allow_matches[0]
                        ),
                    ));
                    return decision;
                }
                decision.reasons.push(DecisionReason::new(
                    "command_allow",
                    format!("Matched allow pattern \"{}\".", allow_matches[0]),
                ));
            } else {
                decision.verdict = decision.verdict.strictest(self.commands.default.verdict());
                let code = "command_default";
                decision.reasons.push(DecisionReason::new(
                    code,
                    format!(
                        "No command rule matched; the default is {}.",
                        self.commands.default.as_str()
                    ),
                ));
            }
        }

        for capability in &classification.capabilities {
            let permission = self.capabilities.permission(*capability);
            decision.verdict = decision.verdict.strictest(permission.verdict());
            let code = match permission {
                Permission::Allow => "capability_allowed",
                Permission::Ask => "capability_ask",
                Permission::Deny => "capability_denied",
            };
            decision.reasons.push(DecisionReason::new(
                code,
                format!(
                    "Capability {} is set to {}.",
                    capability.as_str(),
                    permission.as_str()
                ),
            ));
        }

        match classification.status {
            ClassificationStatus::Known => {}
            ClassificationStatus::UnknownPlatform => {
                decision.verdict = decision.verdict.strictest(Verdict::Ask);
                decision.reasons.push(DecisionReason::new(
                    "unknown_platform",
                    format!(
                        "{} A command can only auto-run once the platform is known.",
                        classification.detail
                    ),
                ));
            }
            ClassificationStatus::UnknownCommand => {
                decision.verdict = decision.verdict.strictest(Verdict::Ask);
                decision.reasons.push(DecisionReason::new(
                    "unknown_classification",
                    format!(
                        "{} An unclassified command cannot auto-run.",
                        classification.detail
                    ),
                ));
            }
        }

        if self.autonomy == Autonomy::ReadOnly {
            if decision.verdict == Verdict::Ask {
                decision.verdict = Verdict::Deny;
                decision.reasons.push(DecisionReason::new(
                    "autonomy_read_only",
                    "Read-only autonomy does not allow approval prompts.",
                ));
            } else if decision.verdict == Verdict::Allow
                && classification.capabilities.iter().any(|capability| {
                    !matches!(
                        capability,
                        Capability::Diagnostics
                            | Capability::ConfigurationRead
                            | Capability::FilesystemRead
                    )
                })
            {
                decision.verdict = Verdict::Deny;
                decision.reasons.push(DecisionReason::new(
                    "autonomy_read_only",
                    "Read-only autonomy refuses commands with write, service, or destructive capabilities.",
                ));
            }
        }

        decision
    }

    pub(crate) fn evaluate_session_targets(
        &self,
        target_count: usize,
        broadcast: bool,
    ) -> Decision {
        let mut decision = Decision::bare(Verdict::Allow);
        if target_count == 0 && self.sessions.require_attachment {
            decision.verdict = Verdict::Deny;
            decision.reasons.push(DecisionReason::new(
                "session_attachment",
                "At least one attached session is required.",
            ));
        }
        if broadcast && !self.sessions.allow_broadcast {
            decision.verdict = Verdict::Deny;
            decision.reasons.push(DecisionReason::new(
                "session_broadcast",
                "Broadcasting to all attached sessions is disabled.",
            ));
        }
        if target_count > self.sessions.max_targets as usize {
            decision.verdict = Verdict::Deny;
            decision.reasons.push(DecisionReason::new(
                "session_max_targets",
                format!(
                    "Requested {} targets, but the maximum is {}.",
                    target_count, self.sessions.max_targets
                ),
            ));
        }
        if decision.verdict == Verdict::Allow {
            decision.reasons.push(DecisionReason::new(
                "session_ok",
                format!("{} target(s) satisfy the session policy.", target_count),
            ));
        }
        decision
    }

    pub(crate) fn evaluate_mcp(&self, shared_session: bool) -> Decision {
        let mut decision = Decision::bare(Verdict::Allow);
        if !self.mcp.enabled {
            decision.verdict = Verdict::Deny;
            decision.reasons.push(DecisionReason::new(
                "mcp_disabled",
                "MCP access is disabled by the agent policy.",
            ));
        } else if self.mcp.shared_sessions_only && !shared_session {
            decision.verdict = Verdict::Deny;
            decision.reasons.push(DecisionReason::new(
                "mcp_shared_only",
                "MCP access is limited to sessions shared with MCP.",
            ));
        } else {
            decision.reasons.push(DecisionReason::new(
                "mcp_allowed",
                "MCP access is allowed by the agent policy.",
            ));
        }
        decision
    }
}

/// Serializable policy summary exposed for settings and the simulator.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PolicyReport {
    pub version: u32,
    pub autonomy: &'static str,
    pub tools: ToolsPolicy,
    pub capabilities: CapabilitiesPolicy,
    pub commands: CommandsPolicy,
    pub sessions: SessionsPolicy,
    pub approvals: ApprovalsPolicy,
    pub limits: LimitsPolicy,
    pub privacy: PrivacyPolicy,
    pub mcp: McpPolicy,
    pub connections: Option<ConnectionsPolicy>,
    pub audit: AuditPolicy,
    pub usage: UsagePolicy,
}

/// Map a v2 decision down to the original command verdict for legacy call
/// sites, preserving the v1 refusal reasons where they correspond.
pub(super) fn to_command_verdict(decision: &Decision) -> CommandVerdict {
    match decision.verdict {
        Verdict::Allow => CommandVerdict::Allow,
        Verdict::Ask => CommandVerdict::Ask,
        Verdict::Deny => {
            let has = |code: &str| decision.reasons.iter().any(|reason| reason.code == code);
            let refusal = if has("invalid_command") {
                Refusal::InvalidCommand
            } else if has("command_deny") {
                Refusal::Denied
            } else if has("compound_syntax") {
                Refusal::CompoundSyntax
            } else if has("tool_denied") || has("tool_ask") {
                Refusal::ToolDenied
            } else if has("capability_denied") {
                Refusal::CapabilityDenied
            } else if has("autonomy_read_only") {
                Refusal::AskNotAllowed
            } else if has("command_default") {
                Refusal::Unmatched
            } else {
                Refusal::Denied
            };
            CommandVerdict::Refuse(refusal)
        }
    }
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

struct Flat<'a> {
    key: &'a str,
    value: &'a str,
    line: usize,
}

struct Parser<'a, 'b> {
    lines: &'b [FmLine<'a>],
    i: usize,
}

impl<'a, 'b> Parser<'a, 'b> {
    fn next(&self) -> Option<FmLine<'a>> {
        self.lines.get(self.i).copied()
    }

    fn peek_deeper(&self, parent_indent: usize) -> Option<FmLine<'a>> {
        self.next().filter(|line| line.indent > parent_indent)
    }

    fn flat_entries(
        &mut self,
        parent_indent: usize,
        section: &str,
    ) -> Result<Vec<Flat<'a>>, PolicyError> {
        let mut entries = Vec::new();
        let mut child_indent: Option<usize> = None;
        while let Some(line) = self.peek_deeper(parent_indent) {
            let expected = *child_indent.get_or_insert(line.indent);
            if line.indent != expected {
                return Err(PolicyError::at(
                    line.number,
                    format!("Inconsistent indentation under '{section}'."),
                ));
            }
            self.i += 1;
            let (key, value) = split_key(&line)?;
            if value.is_empty() && self.next().is_some_and(|next| next.indent > line.indent) {
                return Err(PolicyError::at(
                    line.number,
                    format!("Expected a single value for '{key}'."),
                ));
            }
            entries.push(Flat {
                key,
                value,
                line: line.number,
            });
        }
        Ok(entries)
    }

    fn expect_section_empty(
        &self,
        key_line: &FmLine<'a>,
        value: &str,
        name: &str,
    ) -> Result<(), PolicyError> {
        if !value.is_empty() {
            return Err(PolicyError::at(
                key_line.number,
                format!("Expected '{name}' to be followed by indented fields."),
            ));
        }
        Ok(())
    }
}

fn require_unique(entries: &[Flat<'_>], section: &str) -> Result<(), PolicyError> {
    let mut seen: HashSet<&str> = HashSet::new();
    for entry in entries {
        if !seen.insert(entry.key) {
            return Err(PolicyError::at(
                entry.line,
                format!("Duplicate key '{}' under '{section}'.", entry.key),
            ));
        }
    }
    Ok(())
}

fn parse_bool(raw: &str, line: usize, field: &str) -> Result<bool, PolicyError> {
    if raw.is_empty() {
        return Err(PolicyError::at(
            line,
            format!("Missing value for '{field}'."),
        ));
    }
    if raw.starts_with('[') {
        return Err(PolicyError::at(
            line,
            format!("Expected a single value for '{field}'."),
        ));
    }
    let value = parse_scalar(raw, line)?;
    match value.as_str() {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(PolicyError::at(
            line,
            format!("Unknown value '{other}' for '{field}'; expected 'true' or 'false'."),
        )),
    }
}

fn parse_permission(raw: &str, line: usize, field: &str) -> Result<Permission, PolicyError> {
    if raw.is_empty() {
        return Err(PolicyError::at(
            line,
            format!("Missing value for '{field}'."),
        ));
    }
    if raw.starts_with('[') {
        return Err(PolicyError::at(
            line,
            format!("Expected a single value for '{field}'."),
        ));
    }
    let value = parse_scalar(raw, line)?;
    Permission::parse(&value).ok_or_else(|| {
        PolicyError::at(
            line,
            format!(
                "Unknown permission '{value}' for '{field}'; expected 'allow', 'ask', or 'deny'."
            ),
        )
    })
}

fn parse_uint(raw: &str, line: usize, field: &str, min: u32, max: u32) -> Result<u32, PolicyError> {
    if raw.is_empty() {
        return Err(PolicyError::at(
            line,
            format!("Missing value for '{field}'."),
        ));
    }
    if raw.starts_with('[') {
        return Err(PolicyError::at(
            line,
            format!("Expected a single value for '{field}'."),
        ));
    }
    let value = parse_scalar(raw, line)?;
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(PolicyError::at(
            line,
            format!("The '{field}' must be an integer between {min} and {max}."),
        ));
    }
    let parsed: u64 = value.parse().map_err(|_| {
        PolicyError::at(
            line,
            format!("The '{field}' must be an integer between {min} and {max}."),
        )
    })?;
    if parsed < min as u64 || parsed > max as u64 {
        return Err(PolicyError::at(
            line,
            format!("The '{field}' must be an integer between {min} and {max}."),
        ));
    }
    Ok(parsed as u32)
}

fn parse_money(raw: &str, line: usize, field: &str) -> Result<f64, PolicyError> {
    if raw.is_empty() {
        return Err(PolicyError::at(
            line,
            format!("Missing value for '{field}'."),
        ));
    }
    if raw.starts_with('[') {
        return Err(PolicyError::at(
            line,
            format!("Expected a single value for '{field}'."),
        ));
    }
    let value = parse_scalar(raw, line)?;
    let invalid = || {
        PolicyError::at(
            line,
            format!("The '{field}' must be a non-negative decimal amount."),
        )
    };
    if value.is_empty() || value.len() > 24 {
        return Err(invalid());
    }
    let mut parts = value.split('.');
    let whole = parts.next().unwrap_or("");
    if whole.is_empty() || !whole.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid());
    }
    if let Some(frac) = parts.next()
        && (frac.is_empty() || !frac.bytes().all(|byte| byte.is_ascii_digit()))
    {
        return Err(invalid());
    }
    if parts.next().is_some() {
        return Err(invalid());
    }
    let parsed: f64 = value.parse().map_err(|_| invalid())?;
    if !parsed.is_finite() || parsed < 0.0 || parsed > MAX_COST_USD {
        return Err(PolicyError::at(
            line,
            format!("The '{field}' must be between 0 and {MAX_COST_USD}."),
        ));
    }
    Ok(parsed)
}

fn parse_autonomy(value: &str, line: usize) -> Result<Autonomy, PolicyError> {
    if value.is_empty() {
        return Err(PolicyError::at(line, "Missing value for 'autonomy'."));
    }
    if value.starts_with('[') {
        return Err(PolicyError::at(
            line,
            "Expected a single value for 'autonomy'.",
        ));
    }
    let raw = parse_scalar(value, line)?;
    match raw.as_str() {
        "read-only" => Ok(Autonomy::ReadOnly),
        "confirm" => Ok(Autonomy::Confirm),
        "auto" => Ok(Autonomy::Auto),
        other => Err(PolicyError::at(
            line,
            format!("Unknown autonomy '{other}'; expected 'read-only', 'confirm', or 'auto'."),
        )),
    }
}

pub(super) fn parse(lines: &[FmLine<'_>], _instructions: &str) -> Result<V2Policy, PolicyError> {
    let mut parser = Parser { lines, i: 0 };
    let mut seen: HashSet<String> = HashSet::new();

    let mut version_seen = false;
    let mut autonomy: Option<Autonomy> = None;
    let mut tools: Option<ToolsPolicy> = None;
    let mut capabilities: Option<CapabilitiesPolicy> = None;
    let mut commands: Option<CommandsPolicy> = None;
    let mut sessions: Option<SessionsPolicy> = None;
    let mut approvals: Option<ApprovalsPolicy> = None;
    let mut limits: Option<LimitsPolicy> = None;
    let mut privacy: Option<PrivacyPolicy> = None;
    let mut mcp: Option<McpPolicy> = None;
    let mut connections: Option<ConnectionsPolicy> = None;
    let mut audit: Option<AuditPolicy> = None;
    let mut usage: Option<UsagePolicy> = None;

    while let Some(line) = parser.next() {
        if line.indent != 0 {
            return Err(PolicyError::at(
                line.number,
                "Unexpected indentation; expected a top-level key.",
            ));
        }
        parser.i += 1;
        let (key, value) = split_key(&line)?;
        if !seen.insert(key.to_string()) {
            return Err(PolicyError::at(
                line.number,
                format!("Duplicate key '{key}'."),
            ));
        }
        match key {
            "version" => {
                if value.is_empty() {
                    return Err(PolicyError::at(line.number, "Missing value for 'version'."));
                }
                if value.starts_with('[') {
                    return Err(PolicyError::at(
                        line.number,
                        "Expected a single value for 'version'.",
                    ));
                }
                let raw = parse_scalar(value, line.number)?;
                if raw.parse::<i64>().ok() != Some(2) {
                    return Err(PolicyError::at(
                        line.number,
                        format!("Unsupported version '{raw}'; version 2 is expected here."),
                    ));
                }
                version_seen = true;
            }
            "autonomy" => {
                autonomy = Some(parse_autonomy(value, line.number)?);
            }
            "tools" => {
                tools = Some(parse_tools(&mut parser, &line, value)?);
            }
            "capabilities" => {
                capabilities = Some(parse_capabilities(&mut parser, &line, value)?);
            }
            "commands" => {
                commands = Some(parse_commands(&mut parser, &line, value)?);
            }
            "sessions" => {
                sessions = Some(parse_sessions(&mut parser, &line, value)?);
            }
            "approvals" => {
                approvals = Some(parse_approvals(&mut parser, &line, value)?);
            }
            "limits" => {
                limits = Some(parse_limits(&mut parser, &line, value)?);
            }
            "privacy" => {
                privacy = Some(parse_privacy(&mut parser, &line, value)?);
            }
            "mcp" => {
                mcp = Some(parse_mcp(&mut parser, &line, value)?);
            }
            "connections" => {
                connections = Some(parse_connections(&mut parser, &line, value)?);
            }
            "audit" => {
                audit = Some(parse_audit(&mut parser, &line, value)?);
            }
            "usage" => {
                usage = Some(parse_usage(&mut parser, &line, value)?);
            }
            other => {
                return Err(PolicyError::at(
                    line.number,
                    format!("Unknown key '{other}'."),
                ));
            }
        }
    }

    if !version_seen {
        return Err(PolicyError::whole("Missing required 'version' field."));
    }
    let Some(autonomy) = autonomy else {
        return Err(PolicyError::whole("Missing required 'autonomy' field."));
    };

    Ok(V2Policy {
        autonomy,
        tools: tools.unwrap_or_default(),
        capabilities: capabilities.unwrap_or_default(),
        commands: commands.unwrap_or_default(),
        sessions: sessions.unwrap_or_default(),
        approvals: approvals.unwrap_or_default(),
        limits: limits.unwrap_or_default(),
        privacy: privacy.unwrap_or_default(),
        mcp: mcp.unwrap_or_default(),
        connections,
        audit: audit.unwrap_or_default(),
        usage: usage.unwrap_or_default(),
    })
}

fn parse_tools(
    parser: &mut Parser<'_, '_>,
    key_line: &FmLine<'_>,
    value: &str,
) -> Result<ToolsPolicy, PolicyError> {
    let key_line = *key_line;
    let list_form = value.starts_with('[')
        || (value.is_empty()
            && parser
                .peek_deeper(key_line.indent)
                .is_some_and(|line| line.text.starts_with('-')));
    if list_form {
        if !value.is_empty() && !value.starts_with('[') {
            return Err(PolicyError::at(
                key_line.number,
                "Expected a list of tool names for 'tools'.",
            ));
        }
        let items = parse_list_items(value, &key_line, parser.lines, &mut parser.i, "tools")?;
        let mut policy = ToolsPolicy {
            read_terminal: Permission::Deny,
            device_identity: Permission::Deny,
            run_command: Permission::Deny,
        };
        let mut seen: HashSet<AgentTool> = HashSet::new();
        for (name, line) in items {
            if name.is_empty() {
                return Err(PolicyError::at(line, "Tool name must not be empty."));
            }
            let Some(tool) = AgentTool::parse(&name) else {
                return Err(PolicyError::at(line, format!("Unknown tool '{name}'.")));
            };
            if !seen.insert(tool) {
                return Err(PolicyError::at(
                    line,
                    format!("Duplicate tool '{}'.", tool.as_str()),
                ));
            }
            policy.set(tool, Permission::Allow);
        }
        return Ok(policy);
    }

    if !value.is_empty() {
        return Err(PolicyError::at(
            key_line.number,
            "Expected indented per-tool permissions or a list of tool names for 'tools'.",
        ));
    }
    let entries = parser.flat_entries(key_line.indent, "tools")?;
    require_unique(&entries, "tools")?;
    let mut policy = ToolsPolicy::default();
    for entry in entries {
        if entry.value.is_empty() {
            return Err(PolicyError::at(
                entry.line,
                format!("Missing value for '{}'.", entry.key),
            ));
        }
        let Some(tool) = AgentTool::parse(entry.key) else {
            return Err(PolicyError::at(
                entry.line,
                format!("Unknown tool '{}' under 'tools'.", entry.key),
            ));
        };
        let permission = parse_permission(entry.value, entry.line, entry.key)?;
        policy.set(tool, permission);
    }
    Ok(policy)
}

fn parse_capabilities(
    parser: &mut Parser<'_, '_>,
    key_line: &FmLine<'_>,
    value: &str,
) -> Result<CapabilitiesPolicy, PolicyError> {
    let key_line = *key_line;
    parser.expect_section_empty(&key_line, value, "capabilities")?;
    let entries = parser.flat_entries(key_line.indent, "capabilities")?;
    require_unique(&entries, "capabilities")?;
    let mut policy = CapabilitiesPolicy::default();
    for entry in entries {
        let Some(capability) = Capability::parse(entry.key) else {
            return Err(PolicyError::at(
                entry.line,
                format!("Unknown capability '{}'.", entry.key),
            ));
        };
        let permission = parse_permission(entry.value, entry.line, entry.key)?;
        policy.set(capability, permission);
    }
    Ok(policy)
}

fn parse_commands(
    parser: &mut Parser<'_, '_>,
    key_line: &FmLine<'_>,
    value: &str,
) -> Result<CommandsPolicy, PolicyError> {
    let key_line = *key_line;
    parser.expect_section_empty(&key_line, value, "commands")?;
    let mut policy = CommandsPolicy::default();
    let mut child_indent: Option<usize> = None;
    let mut seen: HashSet<String> = HashSet::new();
    while let Some(child) = parser.peek_deeper(key_line.indent) {
        let expected = *child_indent.get_or_insert(child.indent);
        if child.indent != expected {
            return Err(PolicyError::at(
                child.number,
                "Inconsistent indentation under 'commands'.",
            ));
        }
        parser.i += 1;
        let (child_key, child_value) = split_key(&child)?;
        if !seen.insert(child_key.to_string()) {
            return Err(PolicyError::at(
                child.number,
                format!("Duplicate key '{child_key}' under 'commands'."),
            ));
        }
        match child_key {
            "default" => {
                policy.default = parse_permission(child_value, child.number, "default")?;
            }
            "allow" => {
                policy.allow =
                    parse_pattern_list(child_value, &child, parser.lines, &mut parser.i, "allow")?;
            }
            "ask" => {
                policy.ask =
                    parse_pattern_list(child_value, &child, parser.lines, &mut parser.i, "ask")?;
            }
            "deny" => {
                policy.deny =
                    parse_pattern_list(child_value, &child, parser.lines, &mut parser.i, "deny")?;
            }
            other => {
                return Err(PolicyError::at(
                    child.number,
                    format!(
                        "Unknown key '{other}' under 'commands'; expected 'default', 'allow', 'ask', or 'deny'."
                    ),
                ));
            }
        }
    }
    Ok(policy)
}

fn parse_sessions(
    parser: &mut Parser<'_, '_>,
    key_line: &FmLine<'_>,
    value: &str,
) -> Result<SessionsPolicy, PolicyError> {
    let key_line = *key_line;
    parser.expect_section_empty(&key_line, value, "sessions")?;
    let entries = parser.flat_entries(key_line.indent, "sessions")?;
    require_unique(&entries, "sessions")?;
    let mut policy = SessionsPolicy::default();
    for entry in entries {
        match entry.key {
            "require_attachment" => {
                policy.require_attachment =
                    parse_bool(entry.value, entry.line, "require_attachment")?;
            }
            "allow_broadcast" => {
                policy.allow_broadcast = parse_bool(entry.value, entry.line, "allow_broadcast")?;
            }
            "max_targets" => {
                policy.max_targets =
                    parse_uint(entry.value, entry.line, "max_targets", 1, MAX_TARGETS)?;
            }
            other => {
                return Err(PolicyError::at(
                    entry.line,
                    format!(
                        "Unknown key '{other}' under 'sessions'; expected 'require_attachment', 'allow_broadcast', or 'max_targets'."
                    ),
                ));
            }
        }
    }
    Ok(policy)
}

fn parse_approvals(
    parser: &mut Parser<'_, '_>,
    key_line: &FmLine<'_>,
    value: &str,
) -> Result<ApprovalsPolicy, PolicyError> {
    let key_line = *key_line;
    parser.expect_section_empty(&key_line, value, "approvals")?;
    let entries = parser.flat_entries(key_line.indent, "approvals")?;
    require_unique(&entries, "approvals")?;
    let mut policy = ApprovalsPolicy::default();
    for entry in entries {
        match entry.key {
            "default_scope" => {
                if entry.value.is_empty() {
                    return Err(PolicyError::at(
                        entry.line,
                        "Missing value for 'default_scope'.",
                    ));
                }
                let raw = parse_scalar(entry.value, entry.line)?;
                policy.default_scope = match raw.as_str() {
                    "once" => ApprovalScope::Once,
                    "session" => ApprovalScope::Session,
                    other => {
                        return Err(PolicyError::at(
                            entry.line,
                            format!(
                                "Unknown default_scope '{other}'; expected 'once' or 'session'."
                            ),
                        ));
                    }
                };
            }
            "timeout_seconds" => {
                policy.timeout_seconds = parse_uint(
                    entry.value,
                    entry.line,
                    "timeout_seconds",
                    MIN_TIMEOUT_SECONDS,
                    MAX_TIMEOUT_SECONDS,
                )?;
            }
            "max_lifetime_minutes" => {
                policy.max_lifetime_minutes = parse_uint(
                    entry.value,
                    entry.line,
                    "max_lifetime_minutes",
                    MIN_LIFETIME_MINUTES,
                    MAX_LIFETIME_MINUTES,
                )?;
            }
            "share_between_agents" => {
                let share = parse_bool(entry.value, entry.line, "share_between_agents")?;
                if share {
                    return Err(PolicyError::at(
                        entry.line,
                        "Sharing approvals between agents is not allowed; share_between_agents must be false.",
                    ));
                }
                policy.share_between_agents = false;
            }
            other => {
                return Err(PolicyError::at(
                    entry.line,
                    format!(
                        "Unknown key '{other}' under 'approvals'; expected 'default_scope', 'timeout_seconds', 'max_lifetime_minutes', or 'share_between_agents'."
                    ),
                ));
            }
        }
    }
    Ok(policy)
}

fn parse_limits(
    parser: &mut Parser<'_, '_>,
    key_line: &FmLine<'_>,
    value: &str,
) -> Result<LimitsPolicy, PolicyError> {
    let key_line = *key_line;
    parser.expect_section_empty(&key_line, value, "limits")?;
    let entries = parser.flat_entries(key_line.indent, "limits")?;
    require_unique(&entries, "limits")?;
    let mut policy = LimitsPolicy::default();
    for entry in entries {
        match entry.key {
            "commands_per_turn" => {
                policy.commands_per_turn = parse_uint(
                    entry.value,
                    entry.line,
                    "commands_per_turn",
                    MIN_COMMANDS_PER_TURN,
                    MAX_COMMANDS_PER_TURN,
                )?;
            }
            "commands_per_minute" => {
                policy.commands_per_minute = parse_uint(
                    entry.value,
                    entry.line,
                    "commands_per_minute",
                    MIN_COMMANDS_PER_MINUTE,
                    MAX_COMMANDS_PER_MINUTE,
                )?;
            }
            "max_output_bytes" => {
                policy.max_output_bytes = parse_uint(
                    entry.value,
                    entry.line,
                    "max_output_bytes",
                    MIN_OUTPUT_BYTES,
                    MAX_OUTPUT_BYTES,
                )?;
            }
            other => {
                return Err(PolicyError::at(
                    entry.line,
                    format!(
                        "Unknown key '{other}' under 'limits'; expected 'commands_per_turn', 'commands_per_minute', or 'max_output_bytes'."
                    ),
                ));
            }
        }
    }
    Ok(policy)
}

fn parse_privacy(
    parser: &mut Parser<'_, '_>,
    key_line: &FmLine<'_>,
    value: &str,
) -> Result<PrivacyPolicy, PolicyError> {
    let key_line = *key_line;
    parser.expect_section_empty(&key_line, value, "privacy")?;
    let entries = parser.flat_entries(key_line.indent, "privacy")?;
    require_unique(&entries, "privacy")?;
    let mut policy = PrivacyPolicy::default();
    for entry in entries {
        match entry.key {
            "redact_secrets" => {
                policy.redact_secrets = parse_bool(entry.value, entry.line, "redact_secrets")?;
            }
            "sensitive_output" => {
                if entry.value.is_empty() {
                    return Err(PolicyError::at(
                        entry.line,
                        "Missing value for 'sensitive_output'.",
                    ));
                }
                let raw = parse_scalar(entry.value, entry.line)?;
                policy.sensitive_output = match raw.as_str() {
                    "allow" => SensitivityPolicy::Allow,
                    "ask" => SensitivityPolicy::Ask,
                    "redact" => SensitivityPolicy::Redact,
                    other => {
                        return Err(PolicyError::at(
                            entry.line,
                            format!(
                                "Unknown sensitive_output '{other}'; expected 'allow', 'ask', or 'redact'."
                            ),
                        ));
                    }
                };
            }
            "anonymize" => {
                policy.anonymize = parse_bool(entry.value, entry.line, "anonymize")?;
            }
            other => {
                return Err(PolicyError::at(
                    entry.line,
                    format!(
                        "Unknown key '{other}' under 'privacy'; expected 'redact_secrets', 'sensitive_output', or 'anonymize'."
                    ),
                ));
            }
        }
    }
    Ok(policy)
}

fn parse_mcp(
    parser: &mut Parser<'_, '_>,
    key_line: &FmLine<'_>,
    value: &str,
) -> Result<McpPolicy, PolicyError> {
    let key_line = *key_line;
    parser.expect_section_empty(&key_line, value, "mcp")?;
    let entries = parser.flat_entries(key_line.indent, "mcp")?;
    require_unique(&entries, "mcp")?;
    let mut policy = McpPolicy::default();
    for entry in entries {
        match entry.key {
            "enabled" => {
                policy.enabled = parse_bool(entry.value, entry.line, "enabled")?;
            }
            "shared_sessions_only" => {
                policy.shared_sessions_only =
                    parse_bool(entry.value, entry.line, "shared_sessions_only")?;
            }
            other => {
                return Err(PolicyError::at(
                    entry.line,
                    format!(
                        "Unknown key '{other}' under 'mcp'; expected 'enabled' or 'shared_sessions_only'."
                    ),
                ));
            }
        }
    }
    Ok(policy)
}

fn parse_connections(
    parser: &mut Parser<'_, '_>,
    key_line: &FmLine<'_>,
    value: &str,
) -> Result<ConnectionsPolicy, PolicyError> {
    let key_line = *key_line;
    parser.expect_section_empty(&key_line, value, "connections")?;
    let entries = parser.flat_entries(key_line.indent, "connections")?;
    require_unique(&entries, "connections")?;
    let mut policy = ConnectionsPolicy::default();
    for entry in entries {
        match entry.key {
            "list_devices" => {
                policy.list_devices = parse_permission(entry.value, entry.line, entry.key)?;
            }
            "open_session" => {
                policy.open_session = parse_permission(entry.value, entry.line, entry.key)?;
            }
            "close_session" => {
                policy.close_session = parse_permission(entry.value, entry.line, entry.key)?;
            }
            "reconnect_session" => {
                policy.reconnect_session = parse_permission(entry.value, entry.line, entry.key)?;
            }
            "max_concurrent_sessions" => {
                policy.max_concurrent_sessions = parse_uint(
                    entry.value,
                    entry.line,
                    "max_concurrent_sessions",
                    MIN_CONCURRENT_SESSIONS,
                    MAX_CONCURRENT_SESSIONS,
                )? as usize;
            }
            "agent_owned_only" => {
                let owned = parse_bool(entry.value, entry.line, "agent_owned_only")?;
                if !owned {
                    return Err(PolicyError::at(
                        entry.line,
                        "Agent connections must remain agent-owned; agent_owned_only must be true.",
                    ));
                }
                policy.agent_owned_only = true;
            }
            other => {
                return Err(PolicyError::at(
                    entry.line,
                    format!(
                        "Unknown key '{other}' under 'connections'; expected 'list_devices', 'open_session', 'close_session', 'reconnect_session', 'max_concurrent_sessions', or 'agent_owned_only'."
                    ),
                ));
            }
        }
    }
    Ok(policy)
}

fn parse_audit(
    parser: &mut Parser<'_, '_>,
    key_line: &FmLine<'_>,
    value: &str,
) -> Result<AuditPolicy, PolicyError> {
    let key_line = *key_line;
    parser.expect_section_empty(&key_line, value, "audit")?;
    let entries = parser.flat_entries(key_line.indent, "audit")?;
    require_unique(&entries, "audit")?;
    let mut policy = AuditPolicy::default();
    for entry in entries {
        match entry.key {
            "enabled" => {
                policy.enabled = parse_bool(entry.value, entry.line, "enabled")?;
            }
            "record_output" => {
                let record = parse_bool(entry.value, entry.line, "record_output")?;
                if record {
                    return Err(PolicyError::at(
                        entry.line,
                        "Recording command output is not allowed; record_output must be false.",
                    ));
                }
                policy.record_output = false;
            }
            other => {
                return Err(PolicyError::at(
                    entry.line,
                    format!(
                        "Unknown key '{other}' under 'audit'; expected 'enabled' or 'record_output'."
                    ),
                ));
            }
        }
    }
    Ok(policy)
}

fn parse_usage(
    parser: &mut Parser<'_, '_>,
    key_line: &FmLine<'_>,
    value: &str,
) -> Result<UsagePolicy, PolicyError> {
    let key_line = *key_line;
    parser.expect_section_empty(&key_line, value, "usage")?;
    let mut policy = UsagePolicy::default();
    let mut child_indent: Option<usize> = None;
    let mut seen: HashSet<String> = HashSet::new();
    while let Some(child) = parser.peek_deeper(key_line.indent) {
        let expected = *child_indent.get_or_insert(child.indent);
        if child.indent != expected {
            return Err(PolicyError::at(
                child.number,
                "Inconsistent indentation under 'usage'.",
            ));
        }
        parser.i += 1;
        let (child_key, child_value) = split_key(&child)?;
        if !seen.insert(child_key.to_string()) {
            return Err(PolicyError::at(
                child.number,
                format!("Duplicate key '{child_key}' under 'usage'."),
            ));
        }
        match child_key {
            "tracking" => {
                policy.tracking = parse_bool(child_value, child.number, "tracking")?;
            }
            "limits" => {
                parser.expect_section_empty(&child, child_value, "usage.limits")?;
                let entries = parser.flat_entries(child.indent, "usage.limits")?;
                require_unique(&entries, "usage.limits")?;
                for entry in entries {
                    match entry.key {
                        "max_cost_per_turn" => {
                            policy.limits.max_cost_per_turn =
                                Some(parse_money(entry.value, entry.line, entry.key)?);
                        }
                        "max_cost_per_conversation" => {
                            policy.limits.max_cost_per_conversation =
                                Some(parse_money(entry.value, entry.line, entry.key)?);
                        }
                        "max_cost_per_day" => {
                            policy.limits.max_cost_per_day =
                                Some(parse_money(entry.value, entry.line, entry.key)?);
                        }
                        "max_cost_per_month" => {
                            policy.limits.max_cost_per_month =
                                Some(parse_money(entry.value, entry.line, entry.key)?);
                        }
                        "max_tokens_per_turn" => {
                            policy.limits.max_tokens_per_turn = Some(parse_uint(
                                entry.value,
                                entry.line,
                                entry.key,
                                1,
                                MAX_TOKENS_PER_TURN,
                            )?);
                        }
                        "max_requests_per_turn" => {
                            policy.limits.max_requests_per_turn = Some(parse_uint(
                                entry.value,
                                entry.line,
                                entry.key,
                                1,
                                MAX_REQUESTS_PER_TURN,
                            )?);
                        }
                        other => {
                            return Err(PolicyError::at(
                                entry.line,
                                format!(
                                    "Unknown key '{other}' under 'usage.limits'; expected 'max_cost_per_turn', 'max_cost_per_conversation', 'max_cost_per_day', 'max_cost_per_month', 'max_tokens_per_turn', or 'max_requests_per_turn'."
                                ),
                            ));
                        }
                    }
                }
            }
            "warnings" => {
                parser.expect_section_empty(&child, child_value, "usage.warnings")?;
                let entries = parser.flat_entries(child.indent, "usage.warnings")?;
                require_unique(&entries, "usage.warnings")?;
                for entry in entries {
                    match entry.key {
                        "remaining_percent" => {
                            policy.warnings.remaining_percent =
                                Some(parse_uint(entry.value, entry.line, entry.key, 0, 100)?);
                        }
                        "remaining_credit" => {
                            policy.warnings.remaining_credit =
                                Some(parse_money(entry.value, entry.line, entry.key)?);
                        }
                        other => {
                            return Err(PolicyError::at(
                                entry.line,
                                format!(
                                    "Unknown key '{other}' under 'usage.warnings'; expected 'remaining_percent' or 'remaining_credit'."
                                ),
                            ));
                        }
                    }
                }
            }
            "on_budget_exceeded" => {
                if child_value.is_empty() {
                    return Err(PolicyError::at(
                        child.number,
                        "Missing value for 'on_budget_exceeded'.",
                    ));
                }
                let raw = parse_scalar(child_value, child.number)?;
                match raw.as_str() {
                    "stop" => policy.on_budget_exceeded = BudgetExceededAction::Stop,
                    other => {
                        return Err(PolicyError::at(
                            child.number,
                            format!("Unknown on_budget_exceeded '{other}'; expected 'stop'."),
                        ));
                    }
                }
            }
            "on_usage_unavailable" => {
                if child_value.is_empty() {
                    return Err(PolicyError::at(
                        child.number,
                        "Missing value for 'on_usage_unavailable'.",
                    ));
                }
                let raw = parse_scalar(child_value, child.number)?;
                policy.on_usage_unavailable = match raw.as_str() {
                    "ask" => UsageUnavailableAction::Ask,
                    "stop" => UsageUnavailableAction::Stop,
                    other => {
                        return Err(PolicyError::at(
                            child.number,
                            format!(
                                "Unknown on_usage_unavailable '{other}'; expected 'ask' or 'stop'."
                            ),
                        ));
                    }
                };
            }
            other => {
                return Err(PolicyError::at(
                    child.number,
                    format!(
                        "Unknown key '{other}' under 'usage'; expected 'tracking', 'limits', 'warnings', 'on_budget_exceeded', or 'on_usage_unavailable'."
                    ),
                ));
            }
        }
    }
    Ok(policy)
}

// ---------------------------------------------------------------------------
// AgentPolicy v2-facing API
// ---------------------------------------------------------------------------

impl AgentPolicy {
    fn effective_v2(&self) -> V2Policy {
        match &self.v2 {
            Some(v2) => v2.clone(),
            None => V2Policy::from_v1(self),
        }
    }

    pub(crate) fn tools_policy(&self) -> ToolsPolicy {
        self.effective_v2().tools
    }

    pub(crate) fn capabilities(&self) -> CapabilitiesPolicy {
        self.effective_v2().capabilities
    }

    pub(crate) fn commands_policy(&self) -> CommandsPolicy {
        self.effective_v2().commands
    }

    pub(crate) fn sessions_policy(&self) -> SessionsPolicy {
        self.effective_v2().sessions
    }

    pub(crate) fn approvals_policy(&self) -> ApprovalsPolicy {
        self.effective_v2().approvals
    }

    pub(crate) fn limits_policy(&self) -> LimitsPolicy {
        self.effective_v2().limits
    }

    pub(crate) fn privacy_policy(&self) -> PrivacyPolicy {
        self.effective_v2().privacy
    }

    pub(crate) fn mcp_policy(&self) -> McpPolicy {
        self.effective_v2().mcp
    }

    /// The optional `connections` policy section. `None` for version 1
    /// policies and version 2 policies without the section, which denies all
    /// agent-managed connections.
    pub(crate) fn connections_policy(&self) -> Option<&ConnectionsPolicy> {
        self.v2
            .as_ref()
            .and_then(|v2| v2.connections.as_ref())
    }

    pub(crate) fn audit_policy(&self) -> AuditPolicy {
        self.effective_v2().audit
    }

    pub(crate) fn usage_policy(&self) -> UsagePolicy {
        self.effective_v2().usage
    }

    /// Explainable policy report for settings and the simulator.
    pub(crate) fn report(&self) -> PolicyReport {
        let config = self.effective_v2();
        PolicyReport {
            version: self.version,
            autonomy: self.autonomy.as_str(),
            tools: config.tools,
            capabilities: config.capabilities,
            commands: config.commands,
            sessions: config.sessions,
            approvals: config.approvals,
            limits: config.limits,
            privacy: config.privacy,
            mcp: config.mcp,
            connections: config.connections,
            audit: config.audit,
            usage: config.usage,
        }
    }

    /// Evaluate a tool permission by itself (read_terminal, device_identity or
    /// the run_command tool gate).
    pub(crate) fn evaluate_tool(&self, tool: AgentTool) -> Decision {
        match &self.v2 {
            Some(v2) => v2.evaluate_tool(tool),
            None => {
                let allowed = self.tools.contains(&tool);
                let verdict = if allowed {
                    Verdict::Allow
                } else {
                    Verdict::Deny
                };
                let mut decision = Decision::bare(verdict);
                decision.tool = Some(tool.as_str().to_string());
                decision.reasons.push(DecisionReason::new(
                    if allowed {
                        "tool_allowed"
                    } else {
                        "tool_denied"
                    },
                    format!(
                        "{} is {} in the version 1 tools list.",
                        tool.as_str(),
                        if allowed { "enabled" } else { "not enabled" }
                    ),
                ));
                decision
            }
        }
    }

    /// Evaluate a command with platform context. Version 1 policies keep the
    /// original command decision table; version 2 policies add capability and
    /// classification gates.
    pub(crate) fn evaluate_command(&self, command: &str, ctx: &EvaluationContext) -> Decision {
        match &self.v2 {
            Some(v2) => v2.evaluate_command(command, ctx),
            None => {
                let verdict = self.evaluate_v1(command);
                let mut decision = Decision::bare(Verdict::Allow);
                decision.command = Some(command.to_string());
                decision.platform = ctx.platform;
                decision.reasons.push(match verdict {
                    CommandVerdict::Allow => DecisionReason::new(
                        "command_allow",
                        "Allowed by the version 1 command policy.",
                    ),
                    CommandVerdict::Ask => {
                        decision.verdict = Verdict::Ask;
                        DecisionReason::new(
                            "command_ask",
                            "Requires approval under the version 1 command policy.",
                        )
                    }
                    CommandVerdict::Refuse(refusal) => {
                        decision.verdict = Verdict::Deny;
                        let code = match refusal {
                            Refusal::InvalidCommand => "invalid_command",
                            Refusal::Denied => "command_deny",
                            Refusal::CompoundSyntax => "compound_syntax",
                            Refusal::AskNotAllowed => "autonomy_read_only",
                            Refusal::Unmatched => "command_default",
                            Refusal::CapabilityDenied => "capability_denied",
                            Refusal::ToolDenied => "tool_denied",
                        };
                        DecisionReason::new(code, refusal.reason())
                    }
                });
                decision
            }
        }
    }

    pub(crate) fn evaluate_session_targets(
        &self,
        target_count: usize,
        broadcast: bool,
    ) -> Decision {
        self.effective_v2()
            .evaluate_session_targets(target_count, broadcast)
    }

    pub(crate) fn evaluate_mcp(&self, shared_session: bool) -> Decision {
        self.effective_v2().evaluate_mcp(shared_session)
    }
}
