use super::*;
use crate::agent_identity::Platform;

fn parse_ok(markdown: &str) -> AgentPolicy {
    match AgentPolicy::parse(markdown) {
        Ok(policy) => policy,
        Err(error) => panic!("expected a valid policy, got {error}"),
    }
}

fn parse_err(markdown: &str) -> PolicyError {
    match AgentPolicy::parse(markdown) {
        Ok(_) => panic!("expected a parse error"),
        Err(error) => error,
    }
}

fn assert_err_line(markdown: &str, expected_line: Option<usize>) -> PolicyError {
    let error = parse_err(markdown);
    assert_eq!(
        error.line, expected_line,
        "unexpected line number for error: {error}"
    );
    assert!(
        error.message.ends_with('.'),
        "message must end with a period: {}",
        error.message
    );
    assert!(
        error.message.chars().next().is_some_and(char::is_uppercase),
        "message must be sentence-case: {}",
        error.message
    );
    error
}

fn v2(body: &str) -> AgentPolicy {
    let markdown = format!("---\nversion: 2\nautonomy: confirm\n{body}\n---\nBody\n");
    parse_ok(&markdown)
}

fn v2_autonomy(autonomy: &str, body: &str) -> AgentPolicy {
    let markdown = format!("---\nversion: 2\nautonomy: {autonomy}\n{body}\n---\nBody\n");
    parse_ok(&markdown)
}

fn ctx(platform: Platform) -> EvaluationContext {
    EvaluationContext::with_platform(platform)
}

// ----- Template and report ------------------------------------------------

#[test]
fn template_is_conservative_v2_with_expected_values() {
    let policy = parse_ok(INSTRUCTIONS_TEMPLATE);
    assert_eq!(policy.version(), 2);
    assert_eq!(policy.autonomy(), Autonomy::Confirm);
    // The legacy tool surface stays the two in-app tools in canonical order.
    assert_eq!(
        policy.tools().to_vec(),
        vec![AgentTool::ReadTerminal, AgentTool::RunCommand]
    );
    let tools = policy.tools_policy();
    assert_eq!(tools.read_terminal, Permission::Allow);
    assert_eq!(tools.device_identity, Permission::Allow);
    assert_eq!(tools.run_command, Permission::Allow);

    let capabilities = policy.capabilities();
    assert_eq!(capabilities.diagnostics, Permission::Allow);
    assert_eq!(capabilities.configuration_read, Permission::Allow);
    assert_eq!(capabilities.configuration_write, Permission::Ask);
    assert_eq!(capabilities.filesystem_read, Permission::Allow);
    assert_eq!(capabilities.filesystem_write, Permission::Ask);
    assert_eq!(capabilities.service_control, Permission::Ask);
    assert_eq!(capabilities.destructive, Permission::Deny);

    let commands = policy.commands_policy();
    assert_eq!(commands.default, Permission::Deny);
    assert_eq!(commands.allow.len(), 7);
    assert_eq!(commands.ask.len(), 3);
    assert_eq!(commands.deny.len(), 8);
    assert_eq!(commands.allow[0], "show *");
    assert_eq!(commands.ask[0], "set *");
    assert_eq!(commands.deny[0], "commit *");

    let sessions = policy.sessions_policy();
    assert!(sessions.require_attachment);
    assert!(!sessions.allow_broadcast);
    assert_eq!(sessions.max_targets, 1);

    let approvals = policy.approvals_policy();
    assert_eq!(approvals.default_scope, ApprovalScope::Once);
    assert_eq!(approvals.timeout_seconds, 120);
    assert_eq!(approvals.max_lifetime_minutes, 30);
    assert!(!approvals.share_between_agents);

    let limits = policy.limits_policy();
    assert_eq!(limits.commands_per_turn, 20);
    assert_eq!(limits.commands_per_minute, 30);
    assert_eq!(limits.max_output_bytes, 16384);

    let privacy = policy.privacy_policy();
    assert!(privacy.redact_secrets);
    assert_eq!(privacy.sensitive_output, SensitivityPolicy::Redact);
    assert!(privacy.anonymize);

    let mcp = policy.mcp_policy();
    assert!(mcp.enabled);
    assert!(mcp.shared_sessions_only);

    let audit = policy.audit_policy();
    assert!(audit.enabled);
    assert!(!audit.record_output);

    let usage = policy.usage_policy();
    assert!(usage.tracking);
    assert_eq!(usage.limits.max_cost_per_turn, Some(0.5));
    assert_eq!(usage.limits.max_cost_per_conversation, Some(5.0));
    assert_eq!(usage.limits.max_cost_per_day, Some(10.0));
    assert_eq!(usage.limits.max_cost_per_month, Some(100.0));
    assert_eq!(usage.limits.max_tokens_per_turn, Some(20000));
    assert_eq!(usage.limits.max_requests_per_turn, Some(20));
    assert_eq!(usage.warnings.remaining_percent, Some(20));
    assert_eq!(usage.warnings.remaining_credit, Some(5.0));
    assert_eq!(usage.on_budget_exceeded, BudgetExceededAction::Stop);
    assert_eq!(usage.on_usage_unavailable, UsageUnavailableAction::Stop);
}

#[test]
fn report_is_typed_and_serializes_camel_case() {
    let policy = parse_ok(INSTRUCTIONS_TEMPLATE);
    let report = policy.report();
    assert_eq!(report.version, 2);
    assert_eq!(report.autonomy, "confirm");
    assert_eq!(report.commands.default, Permission::Deny);
    assert_eq!(report.usage.limits.max_cost_per_conversation, Some(5.0));
    let value = serde_json::to_value(&report).unwrap();
    assert_eq!(value["version"], 2);
    assert_eq!(value["commands"]["default"], "deny");
    assert_eq!(value["capabilities"]["configurationWrite"], "ask");
    assert_eq!(value["usage"]["limits"]["maxCostPerConversation"], 5.0);
    assert_eq!(value["usage"]["warnings"]["remainingCredit"], 5.0);
    assert_eq!(value["sessions"]["maxTargets"], 1);
    assert_eq!(value["mcp"]["sharedSessionsOnly"], true);
}

// ----- Backwards compatibility and defaults -------------------------------

#[test]
fn v1_policy_still_parses_and_evaluates_with_v1_rules() {
    let markdown = "\
---
version: 1
autonomy: confirm
tools: [read_terminal, run_command]
commands:
  allow: [\"show *\"]
  ask: [\"set *\"]
  deny: [\"commit *\"]
---
Body
";
    let policy = parse_ok(markdown);
    assert_eq!(policy.version(), 1);
    assert_eq!(policy.evaluate("show version"), CommandVerdict::Allow);
    assert_eq!(policy.evaluate("set hostname x"), CommandVerdict::Ask);
    assert_eq!(
        policy.evaluate("commit config"),
        CommandVerdict::Refuse(Refusal::Denied)
    );
    // Version 1 keeps the original v1 evaluator: platform is irrelevant and
    // unknown commands ask in confirm mode.
    assert_eq!(policy.evaluate("frobnicate"), CommandVerdict::Ask);

    let report = policy.report();
    assert_eq!(report.version, 1);
    assert_eq!(report.tools.read_terminal, Permission::Allow);
    assert_eq!(report.tools.run_command, Permission::Allow);
    assert_eq!(report.tools.device_identity, Permission::Deny);
    assert_eq!(report.commands.default, Permission::Ask);
    assert_eq!(report.commands.allow, vec!["show *"]);
    assert_eq!(report.capabilities.configuration_write, Permission::Ask);
    assert!(report.usage.tracking);
    assert_eq!(report.usage.limits.max_cost_per_turn, None);
}

#[test]
fn v1_decision_adapter_explains_basic_outcomes() {
    let policy = parse_ok(
        "---\nversion: 1\nautonomy: confirm\ntools: [read_terminal]\ncommands:\n  allow: [\"show *\"]\n---\nBody\n",
    );
    let allow = policy.evaluate_command("show version", &ctx(Platform::Shell));
    assert_eq!(allow.verdict, Verdict::Allow);
    assert!(allow.has_reason("command_allow"));
    let tool = policy.evaluate_tool(AgentTool::ReadTerminal);
    assert_eq!(tool.verdict, Verdict::Allow);
    let denied = policy.evaluate_tool(AgentTool::RunCommand);
    assert_eq!(denied.verdict, Verdict::Deny);
    assert!(denied.has_reason("tool_denied"));
}

#[test]
fn v1_decision_adapter_maps_ask_to_ask_not_allow() {
    let policy = parse_ok(
        "---\nversion: 1\nautonomy: confirm\ntools: [run_command]\ncommands:\n  allow: [\"show *\"]\n---\nBody\n",
    );
    let ask = policy.evaluate_command("set hostname lab", &ctx(Platform::Shell));
    assert_eq!(ask.verdict, Verdict::Ask);
    assert!(ask.has_reason("command_ask"));
}

#[test]
fn minimal_v2_applies_conservative_defaults() {
    let policy = parse_ok("---\nversion: 2\nautonomy: confirm\n---\nBody\n");
    assert_eq!(policy.version(), 2);
    let tools = policy.tools_policy();
    assert_eq!(tools.read_terminal, Permission::Allow);
    assert_eq!(tools.device_identity, Permission::Allow);
    assert_eq!(tools.run_command, Permission::Deny);
    let capabilities = policy.capabilities();
    assert_eq!(capabilities.diagnostics, Permission::Allow);
    assert_eq!(capabilities.configuration_read, Permission::Allow);
    assert_eq!(capabilities.configuration_write, Permission::Ask);
    assert_eq!(capabilities.filesystem_read, Permission::Allow);
    assert_eq!(capabilities.filesystem_write, Permission::Ask);
    assert_eq!(capabilities.service_control, Permission::Ask);
    assert_eq!(capabilities.destructive, Permission::Deny);
    assert_eq!(policy.commands_policy().default, Permission::Deny);
    let sessions = policy.sessions_policy();
    assert!(sessions.require_attachment);
    assert!(!sessions.allow_broadcast);
    assert_eq!(sessions.max_targets, 1);
    let approvals = policy.approvals_policy();
    assert_eq!(approvals.default_scope, ApprovalScope::Once);
    assert_eq!(approvals.timeout_seconds, 120);
    assert_eq!(approvals.max_lifetime_minutes, 30);
    assert!(!approvals.share_between_agents);
    let limits = policy.limits_policy();
    assert_eq!(limits.commands_per_turn, 20);
    assert_eq!(limits.commands_per_minute, 30);
    assert_eq!(limits.max_output_bytes, 16384);
    assert_eq!(
        policy.privacy_policy().sensitive_output,
        SensitivityPolicy::Redact
    );
    assert!(policy.mcp_policy().enabled);
    assert!(policy.mcp_policy().shared_sessions_only);
    assert!(policy.audit_policy().enabled);
    assert!(!policy.audit_policy().record_output);
    let usage = policy.usage_policy();
    assert!(usage.tracking);
    assert_eq!(usage.limits.max_cost_per_turn, None);
    assert_eq!(usage.limits.max_tokens_per_turn, None);
    assert_eq!(usage.warnings.remaining_percent, Some(20));
    assert_eq!(usage.warnings.remaining_credit, None);
    assert_eq!(usage.on_usage_unavailable, UsageUnavailableAction::Stop);
}

#[test]
fn v2_accepts_tools_as_list_and_as_map() {
    let from_list = v2("tools:\n  - read_terminal\n  - device_identity\n  - run_command");
    let tools = from_list.tools_policy();
    assert_eq!(tools.read_terminal, Permission::Allow);
    assert_eq!(tools.device_identity, Permission::Allow);
    assert_eq!(tools.run_command, Permission::Allow);
    // Legacy tool vector keeps only the two in-app tools.
    assert_eq!(
        from_list.tools().to_vec(),
        vec![AgentTool::ReadTerminal, AgentTool::RunCommand]
    );

    let inline = v2("tools: [device_identity, run_command]");
    let tools = inline.tools_policy();
    assert_eq!(tools.read_terminal, Permission::Deny);
    assert_eq!(tools.device_identity, Permission::Allow);
    assert_eq!(tools.run_command, Permission::Allow);
    assert_eq!(inline.tools().to_vec(), vec![AgentTool::RunCommand]);

    let mapped = v2("tools:\n  read_terminal: ask\n  device_identity: deny\n  run_command: allow");
    let tools = mapped.tools_policy();
    assert_eq!(tools.read_terminal, Permission::Ask);
    assert_eq!(tools.device_identity, Permission::Deny);
    assert_eq!(tools.run_command, Permission::Allow);
    assert_eq!(
        mapped.tools().to_vec(),
        vec![AgentTool::ReadTerminal, AgentTool::RunCommand]
    );
}

#[test]
fn v2_parses_sections_in_any_order_with_comments_crlf_and_quotes() {
    let lf = r#"---
usage:
  tracking: false
  limits:
    max_cost_per_turn: '1.25' # quoted decimal
  warnings:
    remaining_percent: 0
    remaining_credit: 0
  on_budget_exceeded: "stop"
  on_usage_unavailable: 'ask'
audit:
  enabled: false
  record_output: false
mcp:
  enabled: false
  shared_sessions_only: false
privacy:
  redact_secrets: false
  sensitive_output: ask
  anonymize: false
limits:
  commands_per_turn: 500
  commands_per_minute: 600
  max_output_bytes: 1048576
approvals:
  default_scope: session
  timeout_seconds: 600
  max_lifetime_minutes: 1440
  share_between_agents: false
sessions:
  require_attachment: false
  allow_broadcast: true
  max_targets: 32
commands:
  default: allow
  allow: ["show *", 'display *']
  ask:
    - "set *"
  deny:
    - commit *
capabilities:
  diagnostics: deny
tools:
  read_terminal: deny
autonomy: auto
version: "2"
---
Body
"#;
    let markdown = format!("\u{feff}{}", lf.replace('\n', "\r\n"));
    let policy = parse_ok(&markdown);
    assert_eq!(policy.version(), 2);
    assert_eq!(policy.autonomy(), Autonomy::Auto);
    assert_eq!(policy.tools_policy().read_terminal, Permission::Deny);
    assert_eq!(policy.tools_policy().device_identity, Permission::Allow);
    assert_eq!(policy.capabilities().diagnostics, Permission::Deny);
    assert_eq!(policy.commands_policy().default, Permission::Allow);
    assert_eq!(policy.commands_policy().allow, vec!["show *", "display *"]);
    assert_eq!(policy.commands_policy().deny, vec!["commit *"]);
    assert!(!policy.sessions_policy().require_attachment);
    assert!(policy.sessions_policy().allow_broadcast);
    assert_eq!(policy.sessions_policy().max_targets, 32);
    assert_eq!(
        policy.approvals_policy().default_scope,
        ApprovalScope::Session
    );
    assert_eq!(policy.approvals_policy().timeout_seconds, 600);
    assert_eq!(policy.approvals_policy().max_lifetime_minutes, 1440);
    assert_eq!(policy.limits_policy().commands_per_turn, 500);
    assert_eq!(policy.limits_policy().commands_per_minute, 600);
    assert_eq!(policy.limits_policy().max_output_bytes, 1_048_576);
    assert!(!policy.privacy_policy().redact_secrets);
    assert_eq!(
        policy.privacy_policy().sensitive_output,
        SensitivityPolicy::Ask
    );
    assert!(!policy.privacy_policy().anonymize);
    assert!(!policy.mcp_policy().enabled);
    assert!(!policy.mcp_policy().shared_sessions_only);
    assert!(!policy.audit_policy().enabled);
    let usage = policy.usage_policy();
    assert!(!usage.tracking);
    assert_eq!(usage.limits.max_cost_per_turn, Some(1.25));
    assert_eq!(usage.warnings.remaining_percent, Some(0));
    assert_eq!(usage.warnings.remaining_credit, Some(0.0));
    assert_eq!(usage.on_usage_unavailable, UsageUnavailableAction::Ask);
}

#[test]
fn v2_empty_sections_keep_defaults() {
    let policy = v2(
        "tools:\ncapabilities:\ncommands:\nsessions:\napprovals:\nlimits:\nprivacy:\nmcp:\naudit:\nusage:",
    );
    assert_eq!(policy.version(), 2);
    assert_eq!(policy.tools_policy(), ToolsPolicy::default());
    assert_eq!(policy.commands_policy(), CommandsPolicy::default());
    assert_eq!(policy.sessions_policy(), SessionsPolicy::default());
    assert_eq!(policy.usage_policy(), UsagePolicy::default());
}

// ----- Strict parse errors ------------------------------------------------

#[test]
fn v2_rejects_unknown_and_duplicate_top_level_keys() {
    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\nlegacy: yes\n---\n",
        Some(4),
    );
    assert!(error.message.contains("Unknown key 'legacy'"));

    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\nversion: 2\n---\n",
        Some(4),
    );
    assert!(error.message.contains("Duplicate key 'version'"));

    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\nsessions:\n  max_targets: 1\nsessions:\n---\n",
        Some(6),
    );
    assert!(error.message.contains("Duplicate key 'sessions'"));
}

#[test]
fn v2_requires_autonomy_and_version_two() {
    let error = assert_err_line("---\nversion: 2\n---\nBody\n", None);
    assert!(error.message.contains("'autonomy'"));

    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\nautonomy: auto\n---\n",
        Some(4),
    );
    assert!(error.message.contains("Duplicate key 'autonomy'"));

    assert_err_line("---\nversion: 2\nautonomy: bogus\n---\n", Some(3));
    assert_err_line("---\nversion: \"2\"\nautonomy: [auto]\n---\n", Some(3));
}

#[test]
fn v2_rejects_bad_tools_entries() {
    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\ntools:\n  write_file: allow\n---\n",
        Some(5),
    );
    assert!(error.message.contains("Unknown tool 'write_file'"));

    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\ntools:\n  run_command: maybe\n---\n",
        Some(5),
    );
    assert!(error.message.contains("Unknown permission 'maybe'"));

    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\ntools:\n  run_command: allow\n  run_command: deny\n---\n",
        Some(6),
    );
    assert!(error.message.contains("Duplicate key 'run_command'"));

    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\ntools: [read_terminal, write_file]\n---\n",
        Some(4),
    );
    assert!(error.message.contains("Unknown tool 'write_file'"));

    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\ntools: [read_terminal, read_terminal]\n---\n",
        Some(4),
    );
    assert!(error.message.contains("Duplicate tool 'read_terminal'"));

    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\ntools: read_terminal\n---\n",
        Some(4),
    );
    assert!(error.message.contains("'tools'"));
}

#[test]
fn v2_rejects_bad_capabilities_entries() {
    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\ncapabilities:\n  root_access: allow\n---\n",
        Some(5),
    );
    assert!(error.message.contains("Unknown capability 'root_access'"));

    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\ncapabilities:\n  destructive: ask\n  destructive: deny\n---\n",
        Some(6),
    );
    assert!(error.message.contains("Duplicate key 'destructive'"));

    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\ncapabilities:\n  diagnostics: always\n---\n",
        Some(5),
    );
    assert!(error.message.contains("Unknown permission 'always'"));

    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\ncapabilities: allow\n---\n",
        Some(4),
    );
    assert!(error.message.contains("'capabilities'"));
}

#[test]
fn v2_rejects_bad_commands_entries() {
    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\ncommands:\n  permit: [\"show *\"]\n---\n",
        Some(5),
    );
    assert!(
        error
            .message
            .contains("Unknown key 'permit' under 'commands'")
    );

    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\ncommands:\n  allow: [\"show *\"]\n  allow: [\"ls *\"]\n---\n",
        Some(6),
    );
    assert!(
        error
            .message
            .contains("Duplicate key 'allow' under 'commands'")
    );

    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\ncommands:\n  default: always\n---\n",
        Some(5),
    );
    assert!(error.message.contains("Unknown permission 'always'"));

    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\ncommands:\n  allow: show\n---\n",
        Some(5),
    );
    assert!(error.message.contains("Expected a list for 'allow'"));
}

#[test]
fn v2_rejects_bad_session_entries() {
    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\nsessions:\n  require_attachment: yes\n---\n",
        Some(5),
    );
    assert!(error.message.contains("expected 'true' or 'false'"));

    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\nsessions:\n  max_targets: 0\n---\n",
        Some(5),
    );
    assert!(error.message.contains("'max_targets' must be an integer"));

    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\nsessions:\n  max_targets: 33\n---\n",
        Some(5),
    );
    assert!(error.message.contains("'max_targets' must be an integer"));

    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\nsessions:\n  max_targets: 1.5\n---\n",
        Some(5),
    );
    assert!(error.message.contains("'max_targets' must be an integer"));

    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\nsessions:\n  broadcast: true\n---\n",
        Some(5),
    );
    assert!(
        error
            .message
            .contains("Unknown key 'broadcast' under 'sessions'")
    );
}

#[test]
fn v2_rejects_bad_approval_entries() {
    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\napprovals:\n  share_between_agents: true\n---\n",
        Some(5),
    );
    assert!(error.message.contains("share_between_agents must be false"));

    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\napprovals:\n  default_scope: always\n---\n",
        Some(5),
    );
    assert!(error.message.contains("Unknown default_scope 'always'"));

    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\napprovals:\n  timeout_seconds: 4\n---\n",
        Some(5),
    );
    assert!(
        error
            .message
            .contains("'timeout_seconds' must be an integer")
    );

    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\napprovals:\n  timeout_seconds: 601\n---\n",
        Some(5),
    );
    assert!(
        error
            .message
            .contains("'timeout_seconds' must be an integer")
    );

    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\napprovals:\n  max_lifetime_minutes: 0\n---\n",
        Some(5),
    );
    assert!(
        error
            .message
            .contains("'max_lifetime_minutes' must be an integer")
    );

    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\napprovals:\n  max_lifetime_minutes: 1441\n---\n",
        Some(5),
    );
    assert!(
        error
            .message
            .contains("'max_lifetime_minutes' must be an integer")
    );

    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\napprovals:\n  extra: 1\n---\n",
        Some(5),
    );
    assert!(
        error
            .message
            .contains("Unknown key 'extra' under 'approvals'")
    );
}

#[test]
fn v2_rejects_bad_limit_entries() {
    for bad in ["commands_per_turn: 0", "commands_per_turn: 501"] {
        let markdown = format!("---\nversion: 2\nautonomy: confirm\nlimits:\n  {bad}\n---\n");
        let error = assert_err_line(&markdown, Some(5));
        assert!(
            error
                .message
                .contains("'commands_per_turn' must be an integer")
        );
    }
    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\nlimits:\n  commands_per_minute: 601\n---\n",
        Some(5),
    );
    assert!(
        error
            .message
            .contains("'commands_per_minute' must be an integer")
    );
    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\nlimits:\n  max_output_bytes: 255\n---\n",
        Some(5),
    );
    assert!(
        error
            .message
            .contains("'max_output_bytes' must be an integer")
    );
    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\nlimits:\n  max_output_bytes: 1048577\n---\n",
        Some(5),
    );
    assert!(
        error
            .message
            .contains("'max_output_bytes' must be an integer")
    );
    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\nlimits:\n  max_output_bytes: -1\n---\n",
        Some(5),
    );
    assert!(
        error
            .message
            .contains("'max_output_bytes' must be an integer")
    );
}

#[test]
fn v2_rejects_bad_privacy_mcp_and_audit_entries() {
    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\nprivacy:\n  sensitive_output: hide\n---\n",
        Some(5),
    );
    assert!(error.message.contains("Unknown sensitive_output 'hide'"));

    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\nprivacy:\n  redact_secrets: 1\n---\n",
        Some(5),
    );
    assert!(error.message.contains("expected 'true' or 'false'"));

    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\nmcp:\n  public: true\n---\n",
        Some(5),
    );
    assert!(error.message.contains("Unknown key 'public' under 'mcp'"));

    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\naudit:\n  record_output: true\n---\n",
        Some(5),
    );
    assert!(error.message.contains("record_output must be false"));

    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\naudit:\n  enabled: maybe\n---\n",
        Some(5),
    );
    assert!(error.message.contains("expected 'true' or 'false'"));
}

#[test]
fn v2_rejects_bad_usage_entries() {
    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\nusage:\n  tracking: yes\n---\n",
        Some(5),
    );
    assert!(error.message.contains("expected 'true' or 'false'"));

    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\nusage:\n  limits:\n    max_cost_per_week: 1\n---\n",
        Some(6),
    );
    assert!(
        error
            .message
            .contains("Unknown key 'max_cost_per_week' under 'usage.limits'")
    );

    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\nusage:\n  warnings:\n    remaining_credit: -1\n---\n",
        Some(6),
    );
    assert!(error.message.contains("non-negative decimal amount"));

    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\nusage:\n  warnings:\n    remaining_percent: 101\n---\n",
        Some(6),
    );
    assert!(
        error
            .message
            .contains("'remaining_percent' must be an integer")
    );

    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\nusage:\n  on_budget_exceeded: ask\n---\n",
        Some(5),
    );
    assert!(error.message.contains("Unknown on_budget_exceeded 'ask'"));

    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\nusage:\n  on_usage_unavailable: allow\n---\n",
        Some(5),
    );
    assert!(
        error
            .message
            .contains("Unknown on_usage_unavailable 'allow'")
    );

    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\nusage:\n  limits: 10\n---\n",
        Some(5),
    );
    assert!(error.message.contains("'usage.limits'"));
}

#[test]
fn v2_rejects_invalid_money_formats() {
    for bad in [
        ".5",
        "5.",
        "1.2.3",
        "1e3",
        "NaN",
        "inf",
        "1,5",
        "  ",
        "1000000001",
    ] {
        let markdown = format!(
            "---\nversion: 2\nautonomy: confirm\nusage:\n  limits:\n    max_cost_per_turn: \"{bad}\"\n---\n"
        );
        let error = parse_err(&markdown);
        assert!(
            error.message.contains("non-negative decimal amount")
                || error.message.contains("must be between 0 and"),
            "unexpected error for {bad:?}: {}",
            error.message
        );
    }
}

#[test]
fn v2_rejects_inconsistent_nesting_and_indentation() {
    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\nsessions:\n    require_attachment: true\n  max_targets: 1\n---\n",
        Some(6),
    );
    assert!(
        error
            .message
            .contains("Inconsistent indentation under 'sessions'")
    );

    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\n  autonomy: confirm\n---\n",
        Some(4),
    );
    assert!(error.message.contains("Unexpected indentation"));

    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\nsessions:\n  require_attachment:\n    - true\n---\n",
        Some(5),
    );
    assert!(error.message.contains("'require_attachment'"));

    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\nusage:\n  limits:\n    max_cost_per_turn: 1\n  limits:\n    max_cost_per_day: 2\n---\n",
        Some(7),
    );
    assert!(
        error
            .message
            .contains("Duplicate key 'limits' under 'usage'")
    );
}

// ----- Evaluation: explicit deny, classification, capabilities -------------

fn command_policy(autonomy: &str, body: &str) -> AgentPolicy {
    v2_autonomy(autonomy, body)
}

#[test]
fn explicit_command_deny_wins_over_allow_capabilities_and_tools() {
    let policy = command_policy(
        "auto",
        "tools:\n  run_command: allow\ncapabilities:\n  diagnostics: allow\ncommands:\n  default: allow\n  allow: [\"show *\"]\n  deny: [\"show secret*\"]",
    );
    let decision = policy.evaluate_command("show secret version", &ctx(Platform::ShowCli));
    assert_eq!(decision.verdict, Verdict::Deny);
    assert!(decision.has_reason("command_deny"));
    assert!(decision.reasons[0].detail.contains("show secret*"));
    // The explicit deny is reported before capability/allow explanations.
    assert!(!decision.has_reason("capability_allowed"));
}

#[test]
fn allow_requires_known_platform_and_known_command() {
    let policy = command_policy(
        "auto",
        "tools:\n  run_command: allow\ncapabilities:\n  diagnostics: allow\n  configuration_read: allow\n  filesystem_read: allow\ncommands:\n  default: deny\n  allow: [\"show *\", \"display *\", \"ls *\", \"cat *\", \"ping *\"]",
    );
    // Known platform and known command can auto-run.
    let decision = policy.evaluate_command("show version", &ctx(Platform::ShowCli));
    assert_eq!(decision.verdict, Verdict::Allow);
    assert!(decision.allows_auto_run());
    assert!(decision.has_reason("command_allow"));
    assert!(decision.has_reason("capability_allowed"));

    // Same command on the wrong platform (or an unknown platform) cannot.
    let wrong = policy.evaluate_command("show version", &ctx(Platform::Shell));
    assert_eq!(wrong.verdict, Verdict::Ask);
    assert!(wrong.has_reason("unknown_classification"));
    let unknown_platform = policy.evaluate_command("show version", &EvaluationContext::default());
    assert_eq!(unknown_platform.verdict, Verdict::Ask);
    assert!(unknown_platform.has_reason("unknown_platform"));
    assert!(unknown_platform.has_reason("command_allow"));

    // Platform-specific read-only commands classify on the right platform.
    assert_eq!(
        policy
            .evaluate_command("display version", &ctx(Platform::DisplayCli))
            .verdict,
        Verdict::Allow
    );
    assert_eq!(
        policy
            .evaluate_command("display version", &ctx(Platform::ShowCli))
            .verdict,
        Verdict::Ask
    );
    assert_eq!(
        policy
            .evaluate_command("ls -la /etc", &ctx(Platform::Shell))
            .verdict,
        Verdict::Allow
    );
    assert_eq!(
        policy
            .evaluate_command("ls -la", &ctx(Platform::ShowCli))
            .verdict,
        Verdict::Ask
    );
    assert_eq!(
        policy
            .evaluate_command("cat /etc/hosts", &ctx(Platform::Shell))
            .verdict,
        Verdict::Allow
    );
    assert_eq!(
        policy
            .evaluate_command("ping 192.0.2.1", &ctx(Platform::ShowCli))
            .verdict,
        Verdict::Allow
    );
    assert_eq!(
        policy
            .evaluate_command("ping 192.0.2.1", &ctx(Platform::Shell))
            .verdict,
        Verdict::Allow
    );
    assert_eq!(
        policy
            .evaluate_command("ping 192.0.2.1", &ctx(Platform::DisplayCli))
            .verdict,
        Verdict::Allow
    );
}

#[test]
fn capabilities_restrict_allow_and_cannot_loosen_ask_or_deny() {
    let policy = command_policy(
        "auto",
        "tools:\n  run_command: allow\ncapabilities:\n  diagnostics: allow\n  configuration_read: ask\n  configuration_write: allow\n  filesystem_read: ask\n  filesystem_write: deny\n  service_control: ask\n  destructive: deny\ncommands:\n  default: deny\n  allow: [\"show *\", \"cat *\", \"touch *\", \"set *\", \"ls *\"]\n  ask: [\"set *\"]",
    );
    // Allow pattern plus ask capability escalates to ask.
    let cat = policy.evaluate_command("cat /etc/hosts", &ctx(Platform::Shell));
    assert_eq!(cat.verdict, Verdict::Ask);
    assert!(cat.has_reason("capability_ask"));
    let config_read = policy.evaluate_command("show running-config", &ctx(Platform::ShowCli));
    assert_eq!(config_read.verdict, Verdict::Ask);
    assert!(config_read.has_reason("capability_ask"));

    // Allow pattern plus deny capability becomes deny.
    let touch = policy.evaluate_command("touch /tmp/x", &ctx(Platform::Shell));
    assert_eq!(touch.verdict, Verdict::Deny);
    assert!(touch.has_reason("capability_denied"));

    // Capability allow cannot loosen an ask command rule.
    let set = policy.evaluate_command("set hostname x", &ctx(Platform::ShowCli));
    assert_eq!(set.verdict, Verdict::Ask);
    assert!(set.has_reason("command_ask"));
    // Nor can it loosen the deny default.
    let unmatched = policy.evaluate_command("ls -l /tmp", &ctx(Platform::Shell));
    // ls is allowed by pattern but filesystem_read is ask; still ask.
    assert_eq!(unmatched.verdict, Verdict::Ask);
    let denied_default = policy.evaluate_command("pwd", &ctx(Platform::Shell));
    assert_eq!(denied_default.verdict, Verdict::Deny);
    assert!(denied_default.has_reason("command_default"));
}

#[test]
fn destructive_commands_are_denied_even_when_an_allow_pattern_matches() {
    let policy = command_policy(
        "auto",
        "tools:\n  run_command: allow\ncapabilities:\n  destructive: deny\ncommands:\n  default: allow\n  allow: [\"rm *\", \"reboot *\", \"format *\", \"dd *\"]",
    );
    for (platform, command) in [
        (Platform::Shell, "rm -rf /"),
        (Platform::Shell, "dd if=/dev/zero of=/dev/sda"),
        (Platform::ShowCli, "format flash:"),
        (Platform::ShowCli, "reboot now"),
    ] {
        let decision = policy.evaluate_command(command, &ctx(platform));
        assert_eq!(decision.verdict, Verdict::Deny, "{command}");
        assert!(decision.has_reason("capability_denied"), "{command}");
    }
}

#[test]
fn unknown_commands_never_auto_run_even_if_capabilities_allow() {
    let policy = command_policy(
        "auto",
        "tools:\n  run_command: allow\ncapabilities:\n  diagnostics: allow\n  configuration_write: allow\n  filesystem_write: allow\ncommands:\n  default: allow\n  allow: [\"get *\", \"frobnicate *\"]",
    );
    let decision = policy.evaluate_command("get config", &ctx(Platform::ShowCli));
    assert_eq!(decision.verdict, Verdict::Ask);
    assert!(decision.has_reason("unknown_classification"));
    assert_eq!(
        decision.classification,
        ClassificationStatus::UnknownCommand
    );
}

#[test]
fn read_only_autonomy_refuses_asks_and_write_capabilities() {
    let policy = command_policy(
        "read-only",
        "tools:\n  run_command: allow\ncapabilities:\n  diagnostics: allow\n  configuration_read: allow\n  filesystem_read: allow\n  configuration_write: allow\ncommands:\n  default: deny\n  allow: [\"show *\", \"set *\", \"ls *\"]",
    );
    let show = policy.evaluate_command("show version", &ctx(Platform::ShowCli));
    assert_eq!(show.verdict, Verdict::Allow);
    let set_ask = policy.evaluate_command("set hostname x", &ctx(Platform::ShowCli));
    assert_eq!(set_ask.verdict, Verdict::Deny);
    assert!(set_ask.has_reason("autonomy_read_only"));
    // Capability allow cannot override read-only autonomy for a write command.
    assert_eq!(policy.capabilities().configuration_write, Permission::Allow);
    let unknown = policy.evaluate_command("ls --color", &ctx(Platform::ShowCli));
    assert_eq!(unknown.verdict, Verdict::Deny);
    // A shell command classified known read must still allow on read-only.
    let ls = policy.evaluate_command("ls -l", &ctx(Platform::Shell));
    assert_eq!(ls.verdict, Verdict::Allow);
}

#[test]
fn tool_permissions_gate_and_escalate_commands() {
    let denied = command_policy(
        "auto",
        "tools:\n  run_command: deny\ncommands:\n  default: allow\n  allow: [\"show *\"]",
    );
    let decision = denied.evaluate_command("show version", &ctx(Platform::ShowCli));
    assert_eq!(decision.verdict, Verdict::Deny);
    assert!(decision.has_reason("tool_denied"));

    // Explicit command deny still wins over a tool deny.
    let both = command_policy(
        "auto",
        "tools:\n  run_command: deny\ncommands:\n  deny: [\"show *\"]",
    );
    let decision = both.evaluate_command("show version", &ctx(Platform::ShowCli));
    assert_eq!(decision.verdict, Verdict::Deny);
    assert!(decision.has_reason("command_deny"));

    let ask = command_policy(
        "auto",
        "tools:\n  run_command: ask\ncapabilities:\n  diagnostics: allow\ncommands:\n  default: deny\n  allow: [\"show *\"]",
    );
    let decision = ask.evaluate_command("show version", &ctx(Platform::ShowCli));
    assert_eq!(decision.verdict, Verdict::Ask);
    assert!(decision.has_reason("tool_ask"));

    // Tool evaluation reports ask/deny/allow independently.
    assert_eq!(
        ask.evaluate_tool(AgentTool::ReadTerminal).verdict,
        Verdict::Allow
    );
    assert_eq!(
        ask.evaluate_tool(AgentTool::DeviceIdentity).verdict,
        Verdict::Allow
    );
    assert_eq!(
        ask.evaluate_tool(AgentTool::RunCommand).verdict,
        Verdict::Ask
    );

    let tool_policy =
        v2("tools:\n  read_terminal: deny\n  device_identity: ask\n  run_command: deny");
    assert_eq!(
        tool_policy.evaluate_tool(AgentTool::ReadTerminal).verdict,
        Verdict::Deny
    );
    assert_eq!(
        tool_policy.evaluate_tool(AgentTool::DeviceIdentity).verdict,
        Verdict::Ask
    );

    // Read-only autonomy turns a tool ask into deny.
    let read_only = command_policy("read-only", "tools:\n  device_identity: ask");
    let decision = read_only.evaluate_tool(AgentTool::DeviceIdentity);
    assert_eq!(decision.verdict, Verdict::Deny);
    assert!(decision.has_reason("autonomy_read_only"));
}

#[test]
fn compound_syntax_guards_apply_to_v2_patterns() {
    let policy = command_policy(
        "auto",
        "tools:\n  run_command: allow\ncapabilities:\n  diagnostics: allow\n  configuration_read: allow\n  filesystem_read: allow\ncommands:\n  default: deny\n  allow: [\"show *\", \"ls *\", \"show * | include *\"]",
    );
    let smuggled = policy.evaluate_command("show version; rm -rf /", &ctx(Platform::ShowCli));
    assert_eq!(smuggled.verdict, Verdict::Deny);
    assert!(smuggled.has_reason("compound_syntax"));

    // A leading pipe filter is refused when the matching rule cannot contain it.
    let pipe =
        policy.evaluate_command("show running-config | include bgp", &ctx(Platform::ShowCli));
    assert_eq!(pipe.verdict, Verdict::Allow);

    let bad_pipe = policy.evaluate_command("show version | tee file", &ctx(Platform::ShowCli));
    assert_eq!(bad_pipe.verdict, Verdict::Deny);

    // Shell pipelines classify each segment.
    let shell_policy = command_policy(
        "auto",
        "tools:\n  run_command: allow\ncapabilities:\n  filesystem_read: allow\n  destructive: deny\ncommands:\n  default: deny\n  allow: [\"ls * | grep *\"]",
    );
    let pipeline = shell_policy.evaluate_command("ls -l | grep root", &ctx(Platform::Shell));
    assert_eq!(pipeline.verdict, Verdict::Allow);
    let dangerous =
        shell_policy.evaluate_command("ls -l | grep root; rm -rf /", &ctx(Platform::Shell));
    assert_eq!(dangerous.verdict, Verdict::Deny);
}

#[test]
fn v2_default_controls_unmatched_commands() {
    let allow_default = command_policy(
        "auto",
        "tools:\n  run_command: allow\ncapabilities:\n  diagnostics: allow\ncommands:\n  default: allow",
    );
    let decision = allow_default.evaluate_command("show version", &ctx(Platform::ShowCli));
    assert_eq!(decision.verdict, Verdict::Allow);
    assert!(decision.has_reason("command_default"));

    let ask_default = command_policy(
        "auto",
        "tools:\n  run_command: allow\ncapabilities:\n  diagnostics: allow\ncommands:\n  default: ask",
    );
    let decision = ask_default.evaluate_command("show version", &ctx(Platform::ShowCli));
    assert_eq!(decision.verdict, Verdict::Ask);
    assert!(decision.has_reason("command_default"));

    let deny_default = command_policy(
        "auto",
        "tools:\n  run_command: allow\ncapabilities:\n  diagnostics: allow\ncommands:\n  default: deny",
    );
    let decision = deny_default.evaluate_command("show version", &ctx(Platform::ShowCli));
    assert_eq!(decision.verdict, Verdict::Deny);
    assert!(decision.has_reason("command_default"));
}

#[test]
fn v2_invalid_command_is_denied_and_explained() {
    let policy = command_policy("auto", "tools:\n  run_command: allow");
    let decision = policy.evaluate_command("show\u{0007}version", &ctx(Platform::ShowCli));
    assert_eq!(decision.verdict, Verdict::Deny);
    assert!(decision.has_reason("invalid_command"));
}

#[test]
fn legacy_command_verdict_mapping_covers_v2_refusals() {
    let deny = command_policy(
        "auto",
        "tools:\n  run_command: allow\ncommands:\n  deny: [\"show *\"]",
    );
    assert_eq!(
        deny.evaluate("show version"),
        CommandVerdict::Refuse(Refusal::Denied)
    );

    let tool = command_policy("auto", "tools:\n  run_command: deny");
    assert_eq!(
        tool.evaluate("show version"),
        CommandVerdict::Refuse(Refusal::ToolDenied)
    );

    let capability = command_policy(
        "auto",
        "tools:\n  run_command: allow\ncapabilities:\n  diagnostics: deny\ncommands:\n  default: allow",
    );
    let decision = capability.evaluate_command("show version", &ctx(Platform::ShowCli));
    assert_eq!(decision.verdict, Verdict::Deny);
    assert_eq!(
        super::policy_v2::to_command_verdict(&decision),
        CommandVerdict::Refuse(Refusal::CapabilityDenied)
    );

    let unmatched = command_policy(
        "auto",
        "tools:\n  run_command: allow\ncommands:\n  default: deny",
    );
    assert_eq!(
        unmatched.evaluate("show version"),
        CommandVerdict::Refuse(Refusal::Unmatched)
    );

    let compound = command_policy(
        "auto",
        "tools:\n  run_command: allow\ncommands:\n  allow: [\"show *\"]",
    );
    assert_eq!(
        compound.evaluate("show version; rm x"),
        CommandVerdict::Refuse(Refusal::CompoundSyntax)
    );

    let read_only = command_policy(
        "read-only",
        "tools:\n  run_command: allow\ncapabilities:\n  configuration_write: ask\ncommands:\n  ask: [\"set *\"]",
    );
    assert_eq!(
        read_only.evaluate("set hostname x"),
        CommandVerdict::Refuse(Refusal::AskNotAllowed)
    );

    // Unknown platform asks rather than auto-running.
    let unknown_platform = command_policy(
        "auto",
        "tools:\n  run_command: allow\ncommands:\n  default: allow",
    );
    assert_eq!(
        unknown_platform.evaluate("show version"),
        CommandVerdict::Ask
    );
}

// ----- Sessions, MCP ------------------------------------------------------

#[test]
fn session_policy_enforces_attachment_broadcast_and_max_targets() {
    let policy =
        v2("sessions:\n  require_attachment: true\n  allow_broadcast: false\n  max_targets: 1");
    let detached = policy.evaluate_session_targets(0, false);
    assert_eq!(detached.verdict, Verdict::Deny);
    assert!(detached.has_reason("session_attachment"));

    let single = policy.evaluate_session_targets(1, false);
    assert_eq!(single.verdict, Verdict::Allow);
    assert!(single.has_reason("session_ok"));

    let too_many = policy.evaluate_session_targets(2, false);
    assert_eq!(too_many.verdict, Verdict::Deny);
    assert!(too_many.has_reason("session_max_targets"));

    let broadcast = policy.evaluate_session_targets(2, true);
    assert_eq!(broadcast.verdict, Verdict::Deny);
    assert!(broadcast.has_reason("session_broadcast"));
    assert!(broadcast.has_reason("session_max_targets"));

    let relaxed =
        v2("sessions:\n  require_attachment: false\n  allow_broadcast: true\n  max_targets: 3");
    assert_eq!(
        relaxed.evaluate_session_targets(0, false).verdict,
        Verdict::Allow
    );
    let three = relaxed.evaluate_session_targets(3, true);
    assert_eq!(three.verdict, Verdict::Allow);
    let four = relaxed.evaluate_session_targets(4, true);
    assert_eq!(four.verdict, Verdict::Deny);
    assert!(four.has_reason("session_max_targets"));
}

#[test]
fn mcp_policy_gates_enablement_and_shared_sessions() {
    let defaults = v2("");
    let shared = defaults.evaluate_mcp(true);
    assert_eq!(shared.verdict, Verdict::Allow);
    assert!(shared.has_reason("mcp_allowed"));
    let unshared = defaults.evaluate_mcp(false);
    assert_eq!(unshared.verdict, Verdict::Deny);
    assert!(unshared.has_reason("mcp_shared_only"));

    let disabled = v2("mcp:\n  enabled: false\n  shared_sessions_only: false");
    let decision = disabled.evaluate_mcp(true);
    assert_eq!(decision.verdict, Verdict::Deny);
    assert!(decision.has_reason("mcp_disabled"));

    let open = v2("mcp:\n  enabled: true\n  shared_sessions_only: false");
    assert_eq!(open.evaluate_mcp(false).verdict, Verdict::Allow);
}

#[test]
fn v1_session_and_mcp_checks_use_conservative_defaults() {
    let policy = parse_ok(
        "---\nversion: 1\nautonomy: confirm\ntools: [read_terminal, run_command]\n---\nBody\n",
    );
    assert_eq!(
        policy.evaluate_session_targets(0, false).verdict,
        Verdict::Deny
    );
    assert_eq!(
        policy.evaluate_session_targets(1, false).verdict,
        Verdict::Allow
    );
    assert_eq!(policy.evaluate_mcp(true).verdict, Verdict::Allow);
    assert_eq!(policy.evaluate_mcp(false).verdict, Verdict::Deny);
}


#[test]
fn connections_section_defaults_deny_and_absent_section_is_none() {
    // Version 1 and version 2 without the section expose no connections policy.
    assert!(
        parse_ok("---\nversion: 1\nautonomy: confirm\n---\nBody\n")
            .connections_policy()
            .is_none()
    );
    let without = parse_ok("---\nversion: 2\nautonomy: confirm\nmcp:\n  enabled: true\n---\nBody\n");
    assert!(without.connections_policy().is_none());
    assert!(without.report().connections.is_none());

    // An empty section exists but denies every action with the default cap.
    let empty = v2("connections:");
    let connections = empty.connections_policy().expect("section present");
    assert_eq!(connections.list_devices, Permission::Deny);
    assert_eq!(connections.open_session, Permission::Deny);
    assert_eq!(connections.close_session, Permission::Deny);
    assert_eq!(connections.reconnect_session, Permission::Deny);
    assert_eq!(connections.max_concurrent_sessions, 1);
    assert!(connections.agent_owned_only);

    let full = v2(
        "connections:\n  list_devices: allow\n  open_session: ask\n  close_session: allow\n  reconnect_session: deny\n  max_concurrent_sessions: 4\n  agent_owned_only: true",
    );
    let connections = full.connections_policy().expect("section present");
    assert_eq!(connections.list_devices, Permission::Allow);
    assert_eq!(connections.open_session, Permission::Ask);
    assert_eq!(connections.close_session, Permission::Allow);
    assert_eq!(connections.reconnect_session, Permission::Deny);
    assert_eq!(connections.max_concurrent_sessions, 4);
    assert!(connections.agent_owned_only);

    let report = full.report();
    let value = serde_json::to_value(&report).unwrap();
    assert_eq!(value["connections"]["listDevices"], "allow");
    assert_eq!(value["connections"]["maxConcurrentSessions"], 4);
    assert_eq!(value["connections"]["agentOwnedOnly"], true);
    // Older policies serialize the absent section as null, never as allowed.
    assert!(serde_json::to_value(without.report()).unwrap()["connections"].is_null());
}

#[test]
fn connections_section_rejects_unknown_keys_bad_values_and_false_agent_owned() {
    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\nconnections:\n  open_session: maybe\n---\n",
        Some(5),
    );
    assert!(error.message.contains("Unknown permission 'maybe'"));

    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\nconnections:\n  max_concurrent_sessions: 0\n---\n",
        Some(5),
    );
    assert!(error.message.contains("between 1 and 32"));

    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\nconnections:\n  max_concurrent_sessions: 33\n---\n",
        Some(5),
    );
    assert!(error.message.contains("between 1 and 32"));

    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\nconnections:\n  agent_owned_only: false\n---\n",
        Some(5),
    );
    assert!(error.message.contains("agent_owned_only must be true"));

    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\nconnections:\n  list_devices: allow\n  list_devices: deny\n---\n",
        Some(6),
    );
    assert!(error.message.contains("Duplicate key 'list_devices'"));

    let error = assert_err_line(
        "---\nversion: 2\nautonomy: confirm\nconnections:\n  shell: allow\n---\n",
        Some(5),
    );
    assert!(error.message.contains("Unknown key 'shell' under 'connections'"));
}
