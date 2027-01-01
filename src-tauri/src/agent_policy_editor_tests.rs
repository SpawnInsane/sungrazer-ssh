use super::*;
use crate::agent_identity::Platform;
use crate::agent_policy::AgentPolicy;

fn preset(id: &str) -> PolicyPresetView {
    policy_presets()
        .into_iter()
        .find(|preset| preset.id == id)
        .unwrap_or_else(|| panic!("missing preset {id}"))
}

/// Whether a migrated version 2 policy keeps the effective settings of the
/// source policy (its report differs only by the schema version).
fn keeps_settings(migrated: &AgentPolicy, source: &AgentPolicy) -> bool {
    let mut expected = source.report();
    expected.version = migrated.version();
    migrated.report() == expected
}

fn command_verdict(markdown: &str, command: &str, platform: Option<Platform>) -> Verdict {
    let policy = AgentPolicy::parse(markdown).expect("preset must parse");
    policy
        .evaluate_command(command, &EvaluationContext::new(platform))
        .verdict
}

// ---------------------------------------------------------------------------
// Presets
// ---------------------------------------------------------------------------

#[test]
fn every_preset_parses_with_the_real_backend() {
    let presets = policy_presets();
    let mut ids = Vec::new();
    for preset in &presets {
        ids.push(preset.id);
        assert!(
            !preset.label.is_empty(),
            "preset {} has no label",
            preset.id
        );
        assert!(
            !preset.summary.is_empty(),
            "preset {} has no summary",
            preset.id
        );
        let policy = match AgentPolicy::parse(&preset.markdown) {
            Ok(policy) => policy,
            Err(error) => panic!("preset {} failed to parse: {error}", preset.id),
        };
        assert_eq!(
            policy.version(),
            2,
            "preset {} must be version 2",
            preset.id
        );
        assert!(
            !policy.instructions().trim().is_empty(),
            "preset {} has no instructions body",
            preset.id
        );
        assert!(
            preset.markdown.starts_with("---\nversion: 2\n"),
            "preset {} must start with a version 2 frontmatter",
            preset.id
        );
        assert!(preset.markdown.ends_with('\n'));
    }
    ids.sort_unstable();
    let mut expected = vec![
        "custom",
        "diagnostics",
        "lab-automation",
        "network-operator",
        "observer",
        "restricted-production",
    ];
    expected.sort_unstable();
    assert_eq!(ids, expected);
    // Display order puts the custom baseline last.
    assert_eq!(presets.last().map(|preset| preset.id), Some("custom"));
}

#[test]
fn rendered_document_round_trips_every_preset() {
    for preset in policy_presets() {
        let policy = AgentPolicy::parse(&preset.markdown).unwrap();
        let rendered = render_v2_document(&policy.report(), policy.instructions()).unwrap();
        let reparsed = AgentPolicy::parse(&rendered).unwrap_or_else(|error| {
            panic!("rendered preset {} failed to parse: {error}", preset.id)
        });
        assert_eq!(reparsed.report(), policy.report(), "preset {}", preset.id);
        assert_eq!(
            reparsed.instructions(),
            policy.instructions(),
            "preset {}",
            preset.id
        );
        // The rendered document is complete: every section is explicitly set.
        for section in [
            "tools:",
            "capabilities:",
            "commands:",
            "sessions:",
            "approvals:",
            "limits:",
            "privacy:",
            "mcp:",
            "audit:",
            "usage:",
        ] {
            assert!(
                rendered.contains(section),
                "preset {} is missing {section}",
                preset.id
            );
        }
    }
}

#[test]
fn custom_preset_is_the_shipped_conservative_template() {
    let custom = preset(CUSTOM_PRESET_ID);
    assert_eq!(custom.markdown, INSTRUCTIONS_TEMPLATE);
    assert_eq!(custom.label, "Custom");
}

#[test]
fn observer_preset_never_runs_changes_or_asks() {
    let markdown = &preset("observer").markdown;
    let show = Some(Platform::ShowCli);
    let shell = Some(Platform::Shell);
    assert_eq!(
        command_verdict(markdown, "show version", show),
        Verdict::Allow
    );
    assert_eq!(
        command_verdict(markdown, "show running-config", show),
        Verdict::Allow
    );
    assert_eq!(command_verdict(markdown, "ls -l", shell), Verdict::Allow);
    // A change is denied outright, never turned into an approval prompt.
    assert_eq!(
        command_verdict(markdown, "set hostname lab1", show),
        Verdict::Deny
    );
    assert_eq!(
        command_verdict(markdown, "configure terminal", show),
        Verdict::Deny
    );
    assert_eq!(command_verdict(markdown, "commit", show), Verdict::Deny);
    // Unknown platform cannot auto-run, and read-only autonomy cannot ask.
    assert_eq!(
        command_verdict(markdown, "show version", None),
        Verdict::Deny
    );

    let policy = AgentPolicy::parse(markdown).unwrap();
    assert_eq!(policy.autonomy().as_str(), "read-only");
    assert_eq!(
        policy.evaluate_tool(AgentTool::RunCommand).verdict,
        Verdict::Allow
    );
    assert_eq!(
        policy.evaluate_tool(AgentTool::DeviceIdentity).verdict,
        Verdict::Allow
    );
    assert_eq!(policy.report().usage.limits.max_cost_per_day, Some(5.0));
}

#[test]
fn diagnostics_preset_allows_reads_and_asks_for_changes() {
    let markdown = &preset("diagnostics").markdown;
    let show = Some(Platform::ShowCli);
    assert_eq!(
        command_verdict(markdown, "show version", show),
        Verdict::Allow
    );
    assert_eq!(
        command_verdict(markdown, "ping 192.0.2.1", show),
        Verdict::Allow
    );
    assert_eq!(
        command_verdict(markdown, "set hostname lab1", show),
        Verdict::Ask
    );
    assert_eq!(
        command_verdict(markdown, "clear counters", show),
        Verdict::Ask
    );
    assert_eq!(command_verdict(markdown, "commit", show), Verdict::Deny);
    assert_eq!(command_verdict(markdown, "reboot", show), Verdict::Deny);
    assert_eq!(command_verdict(markdown, "rm -rf /", show), Verdict::Deny);

    let policy = AgentPolicy::parse(markdown).unwrap();
    let report = policy.report();
    assert_eq!(report.autonomy, "confirm");
    assert_eq!(report.commands.default.as_str(), "deny");
    assert_eq!(report.approvals.default_scope.as_str(), "once");
    assert_eq!(report.sessions.max_targets, 1);
}

#[test]
fn network_operator_preset_asks_for_scoped_writes_and_denies_commits() {
    let markdown = &preset("network-operator").markdown;
    let show = Some(Platform::ShowCli);
    assert_eq!(
        command_verdict(markdown, "show ip route", show),
        Verdict::Allow
    );
    assert_eq!(
        command_verdict(markdown, "set hostname lab1", show),
        Verdict::Ask
    );
    assert_eq!(
        command_verdict(markdown, "configure terminal", show),
        Verdict::Ask
    );
    assert_eq!(command_verdict(markdown, "commit", show), Verdict::Deny);
    assert_eq!(
        command_verdict(markdown, "write memory", show),
        Verdict::Deny
    );
    assert_eq!(command_verdict(markdown, "reload", show), Verdict::Deny);
    // Unmatched commands fall to the deny default.
    assert_eq!(command_verdict(markdown, "frobnicate", show), Verdict::Deny);

    let policy = AgentPolicy::parse(markdown).unwrap();
    let report = policy.report();
    assert_eq!(report.approvals.default_scope.as_str(), "session");
    assert_eq!(report.sessions.max_targets, 4);
    assert_eq!(report.privacy.sensitive_output.as_str(), "ask");
}

#[test]
fn restricted_production_preset_requires_approval_for_every_command() {
    let markdown = &preset("restricted-production").markdown;
    let show = Some(Platform::ShowCli);
    assert_eq!(
        command_verdict(markdown, "show version", show),
        Verdict::Ask
    );
    assert_eq!(
        command_verdict(markdown, "set hostname lab1", show),
        Verdict::Deny
    );
    assert_eq!(
        command_verdict(markdown, "ls -l", Some(Platform::Shell)),
        Verdict::Deny
    );
    assert_eq!(
        command_verdict(markdown, "cat /etc/hosts", Some(Platform::Shell)),
        Verdict::Deny
    );

    let policy = AgentPolicy::parse(markdown).unwrap();
    let report = policy.report();
    assert_eq!(report.autonomy, "confirm");
    assert_eq!(report.tools.run_command.as_str(), "ask");
    assert_eq!(report.capabilities.filesystem_read.as_str(), "deny");
    assert_eq!(report.capabilities.configuration_write.as_str(), "deny");
    assert!(!report.mcp.enabled);
    assert_eq!(report.limits.max_output_bytes, 8192);
    // MCP access is disabled outright.
    assert_eq!(policy.evaluate_mcp(true).verdict, Verdict::Deny);
}

#[test]
fn lab_automation_preset_runs_changes_but_denies_destructive_commands() {
    let markdown = &preset("lab-automation").markdown;
    let show = Some(Platform::ShowCli);
    assert_eq!(
        command_verdict(markdown, "show version", show),
        Verdict::Allow
    );
    assert_eq!(
        command_verdict(markdown, "set hostname lab1", show),
        Verdict::Allow
    );
    assert_eq!(
        command_verdict(markdown, "configure terminal", show),
        Verdict::Allow
    );
    assert_eq!(command_verdict(markdown, "reboot", show), Verdict::Deny);
    assert_eq!(command_verdict(markdown, "reload", show), Verdict::Deny);
    assert_eq!(
        command_verdict(markdown, "rm -rf /var/tmp/lab", Some(Platform::Shell)),
        Verdict::Deny
    );
    // An unclassified command still never auto-runs.
    assert_eq!(command_verdict(markdown, "frobnicate", show), Verdict::Ask);

    let policy = AgentPolicy::parse(markdown).unwrap();
    let report = policy.report();
    assert_eq!(report.autonomy, "auto");
    assert_eq!(report.commands.default.as_str(), "allow");
    assert_eq!(report.capabilities.configuration_write.as_str(), "allow");
    assert_eq!(report.capabilities.destructive.as_str(), "deny");
    assert!(report.sessions.allow_broadcast);
    assert_eq!(report.sessions.max_targets, 8);
}

// ---------------------------------------------------------------------------
// Inspect
// ---------------------------------------------------------------------------

#[test]
fn inspect_returns_the_report_and_body_of_a_valid_policy() {
    let view = inspect_policy(&preset("observer").markdown);
    assert!(view.ok);
    assert!(view.error.is_none());
    let report = view.report.expect("report");
    assert_eq!(report.version, 2);
    assert_eq!(report.autonomy, "read-only");
    assert!(view.body.starts_with("You observe network devices"));
    assert!(
        view.body
            .ends_with("every configuration change to the operator.\n")
    );
}

#[test]
fn inspect_reports_parser_errors_without_a_report() {
    let view = inspect_policy("---\nversion: 2\nautonomy: full\n---\nBody\n");
    assert!(!view.ok);
    assert!(view.report.is_none());
    assert!(view.body.is_empty());
    let error = view.error.expect("error");
    assert!(error.contains("Line 3"), "unexpected error: {error}");
    assert!(error.contains("Unknown autonomy"));
}

// ---------------------------------------------------------------------------
// Simulator
// ---------------------------------------------------------------------------

fn simulate_request(markdown: &str, target: SimulatorChannel) -> SimulateRequest {
    SimulateRequest {
        text: markdown.to_string(),
        target,
        command: None,
        platform: None,
        tool: None,
        shared_session: None,
        device: None,
        standalone: false,
    }
}

#[test]
fn simulator_evaluates_a_command_with_the_real_evaluator() {
    let markdown = preset("observer").markdown.clone();
    let mut request = simulate_request(&markdown, SimulatorChannel::Agent);
    request.command = Some("show version".to_string());
    request.platform = Some(Platform::ShowCli);
    request.tool = Some("run_command".to_string());
    let response = simulate_policy(&request).unwrap();
    assert!(response.ok);
    assert_eq!(response.version, Some(2));
    let command = response.command.expect("command decision");
    assert_eq!(command.verdict, Verdict::Allow);
    assert!(
        command
            .reasons
            .iter()
            .any(|reason| reason.code == "command_allow")
    );
    assert_eq!(command.platform, Some(Platform::ShowCli));
    assert_eq!(response.tool.unwrap().verdict, Verdict::Allow);
    assert_eq!(response.session.unwrap().verdict, Verdict::Allow);
    assert!(response.mcp.is_none());
    assert_eq!(response.effective, Some(Verdict::Allow));
}

#[test]
fn simulator_denies_what_the_policy_denies() {
    let markdown = preset("observer").markdown.clone();
    let mut request = simulate_request(&markdown, SimulatorChannel::Agent);
    request.command = Some("commit config".to_string());
    request.platform = Some(Platform::ShowCli);
    let response = simulate_policy(&request).unwrap();
    let command = response.command.expect("command decision");
    assert_eq!(command.verdict, Verdict::Deny);
    assert!(
        command
            .reasons
            .iter()
            .any(|reason| reason.code == "command_deny")
    );
    assert_eq!(response.effective, Some(Verdict::Deny));
}

#[test]
fn simulator_unknown_platform_turns_a_read_into_an_approval() {
    let markdown = preset("diagnostics").markdown.clone();
    let mut request = simulate_request(&markdown, SimulatorChannel::Agent);
    request.command = Some("show version".to_string());
    let response = simulate_policy(&request).unwrap();
    let command = response.command.expect("command decision");
    assert_eq!(command.verdict, Verdict::Ask);
    assert!(
        command
            .reasons
            .iter()
            .any(|reason| reason.code == "unknown_platform")
    );
    assert_eq!(response.effective, Some(Verdict::Ask));
}

#[test]
fn simulator_evaluates_the_tool_and_session_gates_for_the_agent_channel() {
    let markdown = preset("restricted-production").markdown.clone();
    let mut request = simulate_request(&markdown, SimulatorChannel::Agent);
    request.tool = Some("run_command".to_string());
    let response = simulate_policy(&request).unwrap();
    assert!(response.command.is_none());
    let tool = response.tool.expect("tool decision");
    assert_eq!(tool.verdict, Verdict::Ask);
    assert!(tool.reasons.iter().any(|reason| reason.code == "tool_ask"));
    let session = response.session.expect("session decision");
    assert_eq!(session.verdict, Verdict::Allow);
    assert!(response.mcp.is_none());
    assert_eq!(response.effective, Some(Verdict::Ask));
}

#[test]
fn simulator_evaluates_the_mcp_gate_and_shared_session_flag() {
    let markdown = preset("restricted-production").markdown.clone();
    let mut request = simulate_request(&markdown, SimulatorChannel::Mcp);
    request.command = Some("show version".to_string());
    request.platform = Some(Platform::ShowCli);
    request.tool = Some("run_command".to_string());
    let response = simulate_policy(&request).unwrap();
    let mcp = response.mcp.expect("mcp decision");
    assert_eq!(mcp.verdict, Verdict::Deny);
    assert!(
        mcp.reasons
            .iter()
            .any(|reason| reason.code == "mcp_disabled")
    );
    assert!(response.session.is_none());
    assert_eq!(response.effective, Some(Verdict::Deny));

    // On a policy that allows MCP, the shared-session flag decides.
    let open = preset("diagnostics").markdown.clone();
    let mut shared = simulate_request(&open, SimulatorChannel::Mcp);
    shared.shared_session = Some(true);
    assert_eq!(
        simulate_policy(&shared).unwrap().mcp.unwrap().verdict,
        Verdict::Allow
    );

    let mut unshared = simulate_request(&open, SimulatorChannel::Mcp);
    unshared.shared_session = Some(false);
    let denied = simulate_policy(&unshared).unwrap();
    assert_eq!(denied.mcp.unwrap().verdict, Verdict::Deny);
    assert_eq!(denied.effective, Some(Verdict::Deny));
}

#[test]
fn simulator_mcp_channel_is_denied_when_mcp_is_off_even_without_a_command() {
    let markdown = preset("restricted-production").markdown.clone();
    let request = simulate_request(&markdown, SimulatorChannel::Mcp);
    let response = simulate_policy(&request).unwrap();
    assert_eq!(response.mcp.unwrap().verdict, Verdict::Deny);
    assert_eq!(response.effective, Some(Verdict::Deny));
}

#[test]
fn simulator_reports_a_broken_draft_instead_of_evaluating_it() {
    let mut request = simulate_request(
        "---\nversion: 2\nautonomy: confirm\ntools:\n  run_command: maybe\n---\nBody\n",
        SimulatorChannel::Agent,
    );
    request.command = Some("show version".to_string());
    let response = simulate_policy(&request).unwrap();
    assert!(!response.ok);
    assert!(response.version.is_none());
    assert!(response.command.is_none());
    assert!(response.tool.is_none());
    assert_eq!(response.effective, None);
    let error = response.policy_error.expect("policy error");
    assert!(
        error.contains("Unknown permission 'maybe'"),
        "unexpected error: {error}"
    );
}

#[test]
fn simulator_rejects_an_unknown_tool_name() {
    let markdown = preset("custom").markdown.clone();
    let mut request = simulate_request(&markdown, SimulatorChannel::Agent);
    request.tool = Some("shell".to_string());
    let error = simulate_policy(&request).unwrap_err();
    assert!(
        error.contains("Unknown simulator tool 'shell'"),
        "unexpected error: {error}"
    );
}

#[test]
fn simulator_evaluates_a_version_one_policy_with_its_original_decision_table() {
    let v1 = "---\nversion: 1\nautonomy: confirm\ncommands:\n  allow: [\"show *\"]\n  deny: [\"commit *\"]\n---\nBody\n";
    let mut request = simulate_request(v1, SimulatorChannel::Agent);
    request.command = Some("show version".to_string());
    let response = simulate_policy(&request).unwrap();
    assert!(response.ok);
    assert_eq!(response.version, Some(1));
    assert_eq!(response.command.unwrap().verdict, Verdict::Allow);

    request.command = Some("set hostname lab1".to_string());
    let asked = simulate_policy(&request).unwrap();
    assert_eq!(asked.command.unwrap().verdict, Verdict::Ask);
}

// ---------------------------------------------------------------------------
// Simulator with saved device and inherited folder restrictions
// ---------------------------------------------------------------------------

fn local_scope_device() -> Uuid {
    Uuid::parse_str("A0E9C4E0-0000-4000-8000-000000000001").unwrap()
}

fn local_instructions_policy(extra: &str) -> String {
    format!(
        "\
---
version: 2
autonomy: confirm
tools:
  read_terminal: allow
  device_identity: allow
  run_command: allow
commands:
  default: allow
{extra}
mcp:
  enabled: true
  shared_sessions_only: false
---
Local scope instructions.
"
    )
}

fn local_policy(extra: &str) -> AgentPolicy {
    AgentPolicy::parse(&local_instructions_policy(extra)).expect("local test policy must parse")
}

fn local_scope(chain: Vec<(String, AgentPolicy)>) -> SimulatorScope {
    SimulatorScope {
        device: local_scope_device(),
        folder: Some("Lab/Edge".to_string()),
        chain,
        error: None,
    }
}

#[test]
fn simulator_layers_inherited_folder_and_device_policies_over_the_draft_global() {
    let device = local_scope_device();
    let folder = "folder:Lab".to_string();
    let branch = "folder:Lab/Edge".to_string();
    let device_key = format!("device:{device}");
    let scope = local_scope(vec![
        (folder.clone(), local_policy("  deny:\n    - \"ping *\"")),
        (
            branch.clone(),
            local_policy("  ask:\n    - \"show version\""),
        ),
        (
            device_key.clone(),
            local_policy("  deny:\n    - \"show clock\""),
        ),
    ]);
    let global = preset("diagnostics").markdown.clone();
    let mut request = simulate_request(&global, SimulatorChannel::Agent);
    request.device = Some(device.to_string());
    request.platform = Some(Platform::ShowCli);
    request.tool = Some("run_command".to_string());

    // The scope view reports the layers in inheritance order.
    request.command = Some("ping 192.0.2.1".to_string());
    let ping = simulate_policy_with_scope(&request, Some(&scope)).unwrap();
    assert!(ping.ok);
    assert_eq!(ping.version, Some(2));
    assert_eq!(
        ping.scope.as_ref().unwrap().keys,
        vec![folder.clone(), branch.clone(), device_key.clone()]
    );
    assert!(!ping.scope.as_ref().unwrap().standalone);
    let denied = ping.command.expect("ping command decision");
    assert_eq!(denied.verdict, Verdict::Deny);
    assert!(
        denied.reasons.iter().any(|reason| {
            reason.code == "scope_restriction" && reason.detail.contains(&format!("{folder}: "))
        }),
        "reasons: {:?}",
        denied.reasons
    );
    assert_eq!(ping.effective, Some(Verdict::Deny));

    // A decision the global allows can be raised to Ask by an inner folder.
    request.command = Some("show version".to_string());
    let show = simulate_policy_with_scope(&request, Some(&scope)).unwrap();
    let asked = show.command.expect("show version decision");
    assert_eq!(asked.verdict, Verdict::Ask);
    assert!(
        asked.reasons.iter().any(|reason| {
            reason.code == "scope_restriction" && reason.detail.contains(&format!("{branch}: "))
        }),
        "reasons: {:?}",
        asked.reasons
    );

    // The device layer can deny a command both ancestor folders allow.
    request.command = Some("show clock".to_string());
    let clock = simulate_policy_with_scope(&request, Some(&scope)).unwrap();
    let clock_denied = clock.command.expect("show clock decision");
    assert_eq!(clock_denied.verdict, Verdict::Deny);
    assert!(
        clock_denied
            .reasons
            .iter()
            .any(|reason| reason.code == "scope_restriction"
                && reason.detail.contains(&format!("{device_key}: "))),
        "reasons: {:?}",
        clock_denied.reasons
    );

    // A local default allow never relaxes a global deny.
    request.command = Some("frobnicate".to_string());
    let unmatched = simulate_policy_with_scope(&request, Some(&scope)).unwrap();
    assert_eq!(
        unmatched.command.expect("unmatched decision").verdict,
        Verdict::Deny
    );
    request.command = Some("reboot".to_string());
    let reboot = simulate_policy_with_scope(&request, Some(&scope)).unwrap();
    assert_eq!(
        reboot.command.expect("reboot decision").verdict,
        Verdict::Deny
    );
}

#[test]
fn simulator_local_tools_and_mcp_can_only_tighten_global_decisions() {
    let device = local_scope_device();
    let device_key = format!("device:{device}");
    let restricted = AgentPolicy::parse(
        "\
---
version: 2
autonomy: confirm
tools:
  read_terminal: deny
  device_identity: deny
  run_command: deny
mcp:
  enabled: false
  shared_sessions_only: false
---
Restricted device.
",
    )
    .unwrap();
    let scope = SimulatorScope {
        device,
        folder: Some("Lab/Edge".to_string()),
        chain: vec![(device_key.clone(), restricted)],
        error: None,
    };
    let global = preset("diagnostics").markdown.clone();

    let mut request = simulate_request(&global, SimulatorChannel::Agent);
    request.device = Some(device.to_string());
    request.tool = Some("run_command".to_string());
    let tool = simulate_policy_with_scope(&request, Some(&scope)).unwrap();
    let tool_denied = tool.tool.expect("tool decision");
    assert_eq!(tool_denied.verdict, Verdict::Deny);
    assert!(
        tool_denied.reasons.iter().any(|reason| {
            reason.code == "scope_restriction" && reason.detail.contains(&format!("{device_key}: "))
        }),
        "reasons: {:?}",
        tool_denied.reasons
    );
    assert_eq!(tool.effective, Some(Verdict::Deny));

    request.tool = Some("read_terminal".to_string());
    let read = simulate_policy_with_scope(&request, Some(&scope))
        .unwrap()
        .tool
        .expect("read decision");
    assert_eq!(read.verdict, Verdict::Deny);

    let mut mcp = simulate_request(&global, SimulatorChannel::Mcp);
    mcp.device = Some(device.to_string());
    mcp.shared_session = Some(true);
    let mcp_denied = simulate_policy_with_scope(&mcp, Some(&scope))
        .unwrap()
        .mcp
        .expect("mcp decision");
    assert_eq!(mcp_denied.verdict, Verdict::Deny);
    assert!(
        mcp_denied
            .reasons
            .iter()
            .any(|reason| reason.code == "scope_restriction"),
        "reasons: {:?}",
        mcp_denied.reasons
    );

    // A local policy cannot re-enable MCP the global policy disabled.
    let disabled_global = preset("restricted-production").markdown.clone();
    let permissive = local_policy("");
    let permissive_scope = SimulatorScope {
        device,
        folder: None,
        chain: vec![(device_key, permissive)],
        error: None,
    };
    let mut mcp_off = simulate_request(&disabled_global, SimulatorChannel::Mcp);
    mcp_off.device = Some(device.to_string());
    mcp_off.shared_session = Some(true);
    let mcp_off = simulate_policy_with_scope(&mcp_off, Some(&permissive_scope))
        .unwrap()
        .mcp
        .expect("mcp decision");
    assert_eq!(mcp_off.verdict, Verdict::Deny);
}

#[test]
fn simulator_standalone_mode_evaluates_only_the_local_chain() {
    let device = local_scope_device();
    let device_key = format!("device:{device}");
    let scope = local_scope(vec![(
        device_key,
        local_policy("  deny:\n    - \"ping *\""),
    )]);

    // The draft text is deliberately invalid: standalone mode ignores it.
    let mut request = simulate_request("not a policy", SimulatorChannel::Agent);
    request.device = Some(device.to_string());
    request.standalone = true;
    request.tool = Some("run_command".to_string());
    request.platform = Some(Platform::ShowCli);
    request.command = Some("ping 192.0.2.1".to_string());

    let denied = simulate_policy_with_scope(&request, Some(&scope)).unwrap();
    assert!(denied.ok);
    assert_eq!(denied.version, None);
    assert!(denied.policy_error.is_none());
    assert!(denied.scope.as_ref().unwrap().standalone);
    assert_eq!(denied.command.expect("command").verdict, Verdict::Deny);
    assert_eq!(denied.tool.expect("tool").verdict, Verdict::Allow);
    // Local-only checks do not add a session-target gate.
    assert!(denied.session.is_none());
    assert_eq!(denied.effective, Some(Verdict::Deny));

    request.command = Some("show version".to_string());
    let allowed = simulate_policy_with_scope(&request, Some(&scope)).unwrap();
    assert_eq!(allowed.command.expect("command").verdict, Verdict::Allow);
    assert_eq!(allowed.effective, Some(Verdict::Allow));
}

#[test]
fn simulator_standalone_mode_requires_a_saved_device() {
    let mut request = simulate_request(&preset("observer").markdown, SimulatorChannel::Agent);
    request.standalone = true;
    let error = simulate_policy(&request).unwrap_err();
    assert!(error.contains("Choose a saved device"), "error: {error}");

    request.standalone = false;
    request.device = Some(local_scope_device().to_string());
    let error = simulate_policy(&request).unwrap_err();
    assert!(error.contains("were not resolved"), "error: {error}");
}

#[test]
fn simulator_broken_local_scope_fails_closed() {
    let device = local_scope_device();
    let scope = SimulatorScope {
        device,
        folder: Some("Lab/Edge".to_string()),
        chain: Vec::new(),
        error: Some("The scoped policy for folder:Lab is invalid: Line 2: nope.".to_string()),
    };
    let global = preset("diagnostics").markdown.clone();
    let mut request = simulate_request(&global, SimulatorChannel::Agent);
    request.device = Some(device.to_string());
    request.platform = Some(Platform::ShowCli);
    request.tool = Some("run_command".to_string());
    request.command = Some("show version".to_string());
    let response = simulate_policy_with_scope(&request, Some(&scope)).unwrap();
    assert!(response.ok);
    for decision in [
        response.command.as_ref().unwrap(),
        response.tool.as_ref().unwrap(),
        response.session.as_ref().unwrap(),
    ] {
        assert_eq!(decision.verdict, Verdict::Deny);
        assert!(
            decision
                .reasons
                .iter()
                .any(|reason| reason.code == "scope_restriction"
                    && reason
                        .detail
                        .contains("The scoped policy for folder:Lab is invalid")),
            "reasons: {:?}",
            decision.reasons
        );
    }
    assert_eq!(response.effective, Some(Verdict::Deny));
    assert_eq!(
        response.scope.as_ref().unwrap().error.as_deref(),
        Some("The scoped policy for folder:Lab is invalid: Line 2: nope.")
    );

    let mut mcp = simulate_request(&global, SimulatorChannel::Mcp);
    mcp.device = Some(device.to_string());
    mcp.shared_session = Some(true);
    let mcp = simulate_policy_with_scope(&mcp, Some(&scope)).unwrap();
    assert_eq!(mcp.mcp.expect("mcp decision").verdict, Verdict::Deny);
}

fn write_saved_device(directory: &Path, device: Uuid, folder: &str) {
    let profiles = format!(
        "[{{\"id\":\"{device}\",\"name\":\"Edge\",\"group\":\"{folder}\",\"protocol\":\"ssh\",\"host\":\"192.0.2.10\",\"username\":\"ops\"}}]\n"
    );
    std::fs::write(directory.join("profiles.json"), profiles).unwrap();
}

#[test]
fn simulator_reads_real_saved_device_and_inherited_folders_from_local_store() {
    let directory = tempfile::tempdir().unwrap();
    let device = local_scope_device();
    write_saved_device(directory.path(), device, "Lab/Edge");
    let store = ScopedPolicyStore::new(directory.path().to_path_buf());
    store
        .save(
            "folder:Lab",
            &local_instructions_policy("  deny:\n    - \"ping *\""),
        )
        .unwrap();
    store
        .save(
            "folder:Lab/Edge",
            &local_instructions_policy("  ask:\n    - \"show version\""),
        )
        .unwrap();
    store
        .save(
            &format!("device:{device}"),
            &local_instructions_policy("  deny:\n    - \"show clock\""),
        )
        .unwrap();

    let scope = resolve_simulator_scope(directory.path(), &device.to_string()).unwrap();
    assert_eq!(scope.device, device);
    assert_eq!(scope.folder.as_deref(), Some("Lab/Edge"));
    assert!(scope.error.is_none());
    assert_eq!(
        scope
            .chain
            .iter()
            .map(|(key, _)| key.as_str())
            .collect::<Vec<_>>(),
        vec![
            "folder:Lab",
            "folder:Lab/Edge",
            format!("device:{device}").as_str()
        ]
    );

    let global = preset("diagnostics").markdown.clone();
    let mut request = simulate_request(&global, SimulatorChannel::Agent);
    request.device = Some(device.to_string());
    request.platform = Some(Platform::ShowCli);
    request.tool = Some("run_command".to_string());
    request.command = Some("ping 192.0.2.1".to_string());
    let response = simulate_policy_with_scope(&request, Some(&scope)).unwrap();
    assert_eq!(
        response.command.expect("ping decision").verdict,
        Verdict::Deny
    );

    request.command = Some("show version".to_string());
    let response = simulate_policy_with_scope(&request, Some(&scope)).unwrap();
    assert_eq!(
        response.command.expect("show version decision").verdict,
        Verdict::Ask
    );

    request.command = Some("show clock".to_string());
    let response = simulate_policy_with_scope(&request, Some(&scope)).unwrap();
    assert_eq!(
        response.command.expect("show clock decision").verdict,
        Verdict::Deny
    );
}

#[test]
fn simulator_scope_resolution_rejects_unknown_devices_and_invalid_local_policies() {
    let directory = tempfile::tempdir().unwrap();
    let device = local_scope_device();
    let error = resolve_simulator_scope(directory.path(), "not-a-device").unwrap_err();
    assert!(
        error.contains("not a valid saved device id"),
        "error: {error}"
    );
    let error = resolve_simulator_scope(directory.path(), &Uuid::new_v4().to_string()).unwrap_err();
    assert!(
        error.contains("not found in the device library"),
        "error: {error}"
    );

    write_saved_device(directory.path(), device, "Lab/Edge");
    let store = ScopedPolicyStore::new(directory.path().to_path_buf());
    store
        .save(&format!("device:{device}"), &local_instructions_policy(""))
        .unwrap();
    // Simulate an external edit that breaks strict syntax.
    let path = directory.path().join("agent-scope.json");
    let mut raw: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    raw["assignments"][format!("device:{device}")] = serde_json::json!("not a policy");
    std::fs::write(&path, serde_json::to_string(&raw).unwrap()).unwrap();

    let scope = resolve_simulator_scope(directory.path(), &device.to_string()).unwrap();
    assert!(scope.chain.is_empty());
    assert!(
        scope
            .error
            .as_deref()
            .is_some_and(|error| error.contains("is invalid")),
        "error: {:?}",
        scope.error
    );
    let mut request = simulate_request(&preset("diagnostics").markdown, SimulatorChannel::Agent);
    request.device = Some(device.to_string());
    request.command = Some("show version".to_string());
    let response = simulate_policy_with_scope(&request, Some(&scope)).unwrap();
    assert_eq!(
        response.command.expect("show version decision").verdict,
        Verdict::Deny
    );
}

// ---------------------------------------------------------------------------
// Migration preview
// ---------------------------------------------------------------------------

const V1_POLICY: &str = "\
---
version: 1
autonomy: confirm
tools:
  - read_terminal
  - run_command
commands:
  allow: [\"show *\", \"display *\"]
  ask:
    - \"set *\"
  deny:
    - \"commit *\"
    - \"write memory\"
---
# Operating notes

Keep `---` markers and _markdown_ formatting exactly as written.
  Indented line stays indented.
";

#[test]
fn migration_preview_produces_an_equivalent_version_two_document() {
    let original = AgentPolicy::parse(V1_POLICY).unwrap();
    let preview = migration_preview(V1_POLICY);
    assert!(preview.applicable, "preview error: {:?}", preview.error);
    assert_eq!(preview.from_version, 1);
    assert_eq!(preview.to_version, 2);
    assert!(preview.error.is_none());
    let markdown = preview.markdown.expect("markdown");

    let migrated = AgentPolicy::parse(&markdown).expect("migrated policy must parse");
    assert_eq!(migrated.version(), 2);
    assert!(keeps_settings(&migrated, &original));
    assert_eq!(migrated.instructions(), original.instructions());
    assert!(
        migrated
            .instructions()
            .starts_with("# Operating notes\n\nKeep `---` markers"),
        "body must be preserved verbatim"
    );
    assert!(markdown.ends_with(original.instructions()));
    assert!(
        !markdown.contains("- \"show *\"\n  - [") && !markdown.contains("tools:\n    "),
        "frontmatter should be canonical"
    );
    assert!(
        preview
            .changes
            .iter()
            .any(|line| line.contains("version 1 becomes version 2"))
    );
    assert!(
        preview
            .changes
            .iter()
            .any(|line| line.contains("read_terminal allow"))
    );
    assert!(
        preview
            .changes
            .iter()
            .any(|line| line.contains("default becomes ask"))
    );
    assert!(
        preview
            .changes
            .iter()
            .any(|line| line.contains("2 allow, 1 ask, 2 deny"))
    );
    assert!(
        preview
            .changes
            .iter()
            .any(|line| line.contains("preserved unchanged"))
    );
}

#[test]
fn migration_preview_is_pure_and_repeatable() {
    let first = migration_preview(V1_POLICY);
    let second = migration_preview(V1_POLICY);
    assert_eq!(first, second);
    // The input string is untouched by construction (borrowed).
    assert!(V1_POLICY.starts_with("---\nversion: 1\n"));
}

#[test]
fn migration_preview_maps_each_autonomy_to_the_documented_default() {
    for (autonomy, expected) in [("confirm", "ask"), ("read-only", "deny"), ("auto", "deny")] {
        let source = format!(
            "---\nversion: 1\nautonomy: {autonomy}\ncommands:\n  allow: [\"show *\"]\n---\nBody\n"
        );
        let preview = migration_preview(&source);
        assert!(
            preview.applicable,
            "autonomy {autonomy}: {:?}",
            preview.error
        );
        let markdown = preview.markdown.unwrap();
        let migrated = AgentPolicy::parse(&markdown).unwrap();
        assert!(keeps_settings(
            &migrated,
            &AgentPolicy::parse(&source).unwrap()
        ));
        assert_eq!(migrated.autonomy().as_str(), autonomy);
        assert_eq!(migrated.report().commands.default.as_str(), expected);
        assert!(markdown.contains(&format!("  default: {expected}\n")));
    }
}

#[test]
fn migration_preview_maps_a_minimal_and_a_maximal_version_one_policy() {
    let minimal = "---\nversion: 1\nautonomy: auto\n---\n";
    let preview = migration_preview(minimal);
    assert!(preview.applicable, "minimal: {:?}", preview.error);
    let markdown = preview.markdown.unwrap();
    let migrated = AgentPolicy::parse(&markdown).unwrap();
    let original = AgentPolicy::parse(minimal).unwrap();
    assert!(keeps_settings(&migrated, &original));
    // Absent tools mean only read_terminal is enabled in version 1.
    assert_eq!(migrated.tools_policy().read_terminal.as_str(), "allow");
    assert_eq!(migrated.tools_policy().device_identity.as_str(), "deny");
    assert_eq!(migrated.tools_policy().run_command.as_str(), "deny");
    assert_eq!(migrated.instructions(), "");

    let full = "---\nversion: 1\nautonomy: confirm\ntools: [read_terminal, run_command]\ncommands:\n  allow: [\"show *\"]\n  ask: [\"set *\", \"edit *\"]\n  deny: [\"commit *\", \"reboot\"]\n---\nBody\n";
    let preview = migration_preview(full);
    let markdown = preview.markdown.unwrap();
    assert!(keeps_settings(
        &AgentPolicy::parse(&markdown).unwrap(),
        &AgentPolicy::parse(full).unwrap()
    ));
    assert!(
        preview
            .changes
            .iter()
            .any(|line| line.contains("1 allow, 2 ask, 2 deny"))
    );
}

#[test]
fn migration_preview_handles_every_pattern_quoting_case() {
    let source = "\
---
version: 1
autonomy: confirm
commands:
  allow:
    - \"show 'quoted' *\"
    - 'say \"hi\" *'
    - both ' and \" here
  ask:
    - 'tick # mark'
---

Body line.
";
    let preview = migration_preview(source);
    // The third allow pattern contains both quote characters and was written
    // bare; it stays bare. The ask pattern contains ' #' and a single quote
    // only, so single-quoting it is safe.
    assert!(preview.applicable, "preview error: {:?}", preview.error);
    let markdown = preview.markdown.unwrap();
    let migrated = AgentPolicy::parse(&markdown).unwrap();
    let original = AgentPolicy::parse(source).unwrap();
    assert!(keeps_settings(&migrated, &original));
    assert_eq!(
        migrated.report().commands.allow,
        vec![
            "show 'quoted' *".to_string(),
            "say \"hi\" *".to_string(),
            "both ' and \" here".to_string()
        ]
    );
    assert_eq!(
        migrated.report().commands.ask,
        vec!["tick # mark".to_string()]
    );
}

#[test]
fn migration_preview_refuses_a_pattern_it_cannot_represent() {
    // Both quote characters plus a comment-like ' #' cannot be expressed in
    // quoted or bare form. Valid version 1 input cannot produce this, so the
    // guard is checked directly on the quoting helper.
    assert_eq!(quote_pattern("show *"), Some("\"show *\"".to_string()));
    assert_eq!(
        quote_pattern("tick # mark"),
        Some("\"tick # mark\"".to_string())
    );
    assert_eq!(
        quote_pattern("both ' and \" here"),
        Some("both ' and \" here".to_string())
    );
    assert_eq!(quote_pattern("both ' and \" # here"), None);
}

#[test]
fn migration_preview_preserves_crlf_comments_and_unusual_bodies() {
    let source = V1_POLICY.replace('\n', "\r\n");
    let preview = migration_preview(&source);
    assert!(preview.applicable, "preview error: {:?}", preview.error);
    let original = AgentPolicy::parse(&source).unwrap();
    let migrated = AgentPolicy::parse(preview.markdown.as_ref().unwrap()).unwrap();
    assert!(keeps_settings(&migrated, &original));
    assert_eq!(migrated.instructions(), original.instructions());
    assert!(migrated.instructions().contains("\r\n"));

    // Comments in the version 1 frontmatter are not part of the effective
    // policy and disappear from the preview's frontmatter, but the body
    // comments stay untouched.
    let commented = "---\n# leading note\nversion: 1\nautonomy: confirm # trailing\ncommands:\n  allow: [\"show *\"]\n---\n# Body heading\nBody # not a comment\n";
    let preview = migration_preview(commented);
    assert!(preview.applicable, "preview error: {:?}", preview.error);
    let markdown = preview.markdown.unwrap();
    let migrated = AgentPolicy::parse(&markdown).unwrap();
    assert_eq!(
        migrated.instructions(),
        "# Body heading\nBody # not a comment\n"
    );
    assert!(!markdown.starts_with("# leading note"));
}

#[test]
fn migration_preview_is_not_applicable_for_version_two_or_invalid_policies() {
    let v2 = preset("observer").markdown.clone();
    let preview = migration_preview(&v2);
    assert!(!preview.applicable);
    assert_eq!(preview.from_version, 2);
    assert_eq!(preview.to_version, 2);
    assert!(preview.markdown.is_none());
    assert!(preview.error.is_none());
    assert_eq!(
        preview.changes,
        vec!["This policy already uses schema version 2; no migration is needed.".to_string()]
    );

    let invalid = "---\nversion: 1\nautonomy: full\n---\nBody\n";
    let preview = migration_preview(invalid);
    assert!(!preview.applicable);
    assert_eq!(preview.from_version, 0);
    assert!(preview.markdown.is_none());
    assert!(preview.error.unwrap().contains("Unknown autonomy 'full'"));

    let empty = migration_preview("");
    assert!(!empty.applicable);
    assert!(empty.error.is_some());
}
