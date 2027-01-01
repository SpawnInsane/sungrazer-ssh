//! Visual policy editor support: shipped `agent.md` presets, a version 1
//! migration preview and a pure command simulator.
//!
//! Nothing in this module writes a file, opens a session or runs a command.
//! The simulator and the migration preview are read-only evaluations against
//! the real parser and evaluator in [`crate::agent_policy`]; saving remains the
//! operator's explicit action in the settings pane.

use crate::agent::AgentState;
use crate::agent_identity::Platform;
use crate::agent_policy::{
    AgentPolicy, AgentTool, ClassificationStatus, CommandVerdict, Decision, DecisionReason,
    EvaluationContext, INSTRUCTIONS_TEMPLATE, PolicyReport, Verdict,
};
use crate::agent_scope::{ScopedPolicyStore, restrict_decision};
use crate::profiles::Profiles;
use serde::{Deserialize, Serialize};
use std::path::Path;
use tauri::{AppHandle, Manager};
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Presets
// ---------------------------------------------------------------------------

/// One shipped policy preset shown in the visual editor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PolicyPresetView {
    pub(crate) id: &'static str,
    pub(crate) label: &'static str,
    pub(crate) summary: &'static str,
    pub(crate) markdown: String,
}

/// Stable identifier of the conservative custom starting point.
pub(crate) const CUSTOM_PRESET_ID: &str = "custom";

/// Version 2 policy that never changes device state and cannot prompt.
const OBSERVER_PRESET: &str = "\
---
version: 2
autonomy: read-only
tools:
  read_terminal: allow
  device_identity: allow
  run_command: allow
capabilities:
  diagnostics: allow
  configuration_read: allow
  configuration_write: deny
  filesystem_read: allow
  filesystem_write: deny
  service_control: deny
  destructive: deny
commands:
  default: deny
  allow:
    - \"show *\"
    - \"display *\"
    - \"get *\"
    - \"ping *\"
    - \"traceroute *\"
    - \"ls *\"
    - \"dir *\"
    - \"cat *\"
  ask: []
  deny:
    - \"configure *\"
    - \"conf t\"
    - \"set *\"
    - \"edit *\"
    - \"delete *\"
    - \"commit\"
    - \"commit *\"
    - \"write memory\"
    - \"reload *\"
    - \"reboot\"
    - \"reboot *\"
    - \"rm *\"
    - \"format *\"
sessions:
  require_attachment: true
  allow_broadcast: false
  max_targets: 1
approvals:
  default_scope: once
  timeout_seconds: 120
  max_lifetime_minutes: 15
  share_between_agents: false
limits:
  commands_per_turn: 15
  commands_per_minute: 20
  max_output_bytes: 16384
privacy:
  redact_secrets: true
  sensitive_output: redact
  anonymize: true
mcp:
  enabled: true
  shared_sessions_only: true
audit:
  enabled: true
  record_output: false
usage:
  tracking: true
  limits:
    max_cost_per_turn: 0.25
    max_cost_per_conversation: 2.00
    max_cost_per_day: 5.00
    max_cost_per_month: 50.00
    max_tokens_per_turn: 12000
    max_requests_per_turn: 15
  warnings:
    remaining_percent: 25
    remaining_credit: 2.00
  on_budget_exceeded: stop
  on_usage_unavailable: stop
---
You observe network devices through the attached session. Only run read-only
inspection commands, explain what you are checking before you run it, and leave
every configuration change to the operator.
";

/// Version 2 policy for troubleshooting with approvals on changes.
const DIAGNOSTICS_PRESET: &str = "\
---
version: 2
autonomy: confirm
tools:
  read_terminal: allow
  device_identity: allow
  run_command: allow
capabilities:
  diagnostics: allow
  configuration_read: allow
  configuration_write: ask
  filesystem_read: allow
  filesystem_write: deny
  service_control: ask
  destructive: deny
commands:
  default: deny
  allow:
    - \"show *\"
    - \"display *\"
    - \"get *\"
    - \"ping *\"
    - \"traceroute *\"
    - \"traceroute6 *\"
    - \"tcpdump *\"
    - \"ls *\"
    - \"cat *\"
  ask:
    - \"set *\"
    - \"edit *\"
    - \"clear *\"
    - \"debug *\"
    - \"restart *\"
  deny:
    - \"commit\"
    - \"commit *\"
    - \"write memory\"
    - \"erase *\"
    - \"format *\"
    - \"delete *\"
    - \"reload *\"
    - \"reboot\"
    - \"reboot *\"
    - \"rm *\"
sessions:
  require_attachment: true
  allow_broadcast: false
  max_targets: 1
approvals:
  default_scope: once
  timeout_seconds: 120
  max_lifetime_minutes: 30
  share_between_agents: false
limits:
  commands_per_turn: 25
  commands_per_minute: 40
  max_output_bytes: 32768
privacy:
  redact_secrets: true
  sensitive_output: redact
  anonymize: true
mcp:
  enabled: true
  shared_sessions_only: true
audit:
  enabled: true
  record_output: false
usage:
  tracking: true
  limits:
    max_cost_per_turn: 0.50
    max_cost_per_conversation: 4.00
    max_cost_per_day: 10.00
    max_cost_per_month: 100.00
    max_tokens_per_turn: 20000
    max_requests_per_turn: 25
  warnings:
    remaining_percent: 20
    remaining_credit: 5.00
  on_budget_exceeded: stop
  on_usage_unavailable: stop
---
You troubleshoot connectivity and device health using the attached session.
Prefer read-only diagnostics, explain what you are checking, and ask before
changing any configuration or service state.
";

/// Version 2 policy for day-to-day operator assistance with scoped writes.
const NETWORK_OPERATOR_PRESET: &str = "\
---
version: 2
autonomy: confirm
tools:
  read_terminal: allow
  device_identity: allow
  run_command: allow
capabilities:
  diagnostics: allow
  configuration_read: allow
  configuration_write: ask
  filesystem_read: allow
  filesystem_write: ask
  service_control: ask
  destructive: deny
commands:
  default: deny
  allow:
    - \"show *\"
    - \"display *\"
    - \"get *\"
    - \"ping *\"
    - \"traceroute *\"
    - \"ls *\"
    - \"cat *\"
  ask:
    - \"set *\"
    - \"edit *\"
    - \"configure *\"
    - \"conf t\"
    - \"interface *\"
    - \"ip *\"
    - \"ipv6 *\"
    - \"clear *\"
    - \"debug *\"
    - \"undo *\"
    - \"copy *\"
  deny:
    - \"commit\"
    - \"commit *\"
    - \"write memory\"
    - \"copy running-config startup-config\"
    - \"erase *\"
    - \"format *\"
    - \"delete *\"
    - \"reload\"
    - \"reload *\"
    - \"reboot\"
    - \"reboot *\"
    - \"rm *\"
sessions:
  require_attachment: true
  allow_broadcast: false
  max_targets: 4
approvals:
  default_scope: session
  timeout_seconds: 180
  max_lifetime_minutes: 60
  share_between_agents: false
limits:
  commands_per_turn: 40
  commands_per_minute: 60
  max_output_bytes: 65536
privacy:
  redact_secrets: true
  sensitive_output: ask
  anonymize: true
mcp:
  enabled: true
  shared_sessions_only: true
audit:
  enabled: true
  record_output: false
usage:
  tracking: true
  limits:
    max_cost_per_turn: 1.00
    max_cost_per_conversation: 10.00
    max_cost_per_day: 25.00
    max_cost_per_month: 250.00
    max_tokens_per_turn: 40000
    max_requests_per_turn: 40
  warnings:
    remaining_percent: 20
    remaining_credit: 10.00
  on_budget_exceeded: stop
  on_usage_unavailable: stop
---
You help operate the devices in the attached session. Inspect before you change
anything, explain each proposed change before running it, and leave commits,
saves, and reloads to the operator.
";

/// Version 2 policy for locked-down production access.
const RESTRICTED_PRODUCTION_PRESET: &str = "\
---
version: 2
autonomy: confirm
tools:
  read_terminal: allow
  device_identity: allow
  run_command: ask
capabilities:
  diagnostics: allow
  configuration_read: allow
  configuration_write: deny
  filesystem_read: deny
  filesystem_write: deny
  service_control: deny
  destructive: deny
commands:
  default: deny
  allow:
    - \"show *\"
    - \"display *\"
    - \"get *\"
  ask: []
  deny:
    - \"set *\"
    - \"edit *\"
    - \"configure *\"
    - \"conf t\"
    - \"delete *\"
    - \"commit\"
    - \"commit *\"
    - \"write memory\"
    - \"erase *\"
    - \"format *\"
    - \"reload\"
    - \"reload *\"
    - \"reboot\"
    - \"reboot *\"
    - \"rm *\"
sessions:
  require_attachment: true
  allow_broadcast: false
  max_targets: 1
approvals:
  default_scope: once
  timeout_seconds: 60
  max_lifetime_minutes: 10
  share_between_agents: false
limits:
  commands_per_turn: 10
  commands_per_minute: 15
  max_output_bytes: 8192
privacy:
  redact_secrets: true
  sensitive_output: redact
  anonymize: true
mcp:
  enabled: false
  shared_sessions_only: true
audit:
  enabled: true
  record_output: false
usage:
  tracking: true
  limits:
    max_cost_per_turn: 0.25
    max_cost_per_conversation: 1.50
    max_cost_per_day: 5.00
    max_cost_per_month: 50.00
    max_tokens_per_turn: 8000
    max_requests_per_turn: 10
  warnings:
    remaining_percent: 30
    remaining_credit: 2.00
  on_budget_exceeded: stop
  on_usage_unavailable: stop
---
You assist with a production network under change control. Use read-only
inspection only; describe any change you would make and let the operator apply
it through the change process. Never run configuration, file-writing, service,
or destructive commands.
";

/// Version 2 policy for unattended lab work with destructive actions denied.
const LAB_AUTOMATION_PRESET: &str = "\
---
version: 2
autonomy: auto
tools:
  read_terminal: allow
  device_identity: allow
  run_command: allow
capabilities:
  diagnostics: allow
  configuration_read: allow
  configuration_write: allow
  filesystem_read: allow
  filesystem_write: allow
  service_control: allow
  destructive: deny
commands:
  default: allow
  allow: []
  ask: []
  deny:
    - \"reboot\"
    - \"reboot *\"
    - \"reload\"
    - \"reload *\"
    - \"format *\"
    - \"erase *\"
    - \"factory-reset *\"
    - \"rm -rf *\"
    - \"rm -r *\"
sessions:
  require_attachment: true
  allow_broadcast: true
  max_targets: 8
approvals:
  default_scope: session
  timeout_seconds: 90
  max_lifetime_minutes: 240
  share_between_agents: false
limits:
  commands_per_turn: 100
  commands_per_minute: 120
  max_output_bytes: 65536
privacy:
  redact_secrets: true
  sensitive_output: allow
  anonymize: false
mcp:
  enabled: true
  shared_sessions_only: true
audit:
  enabled: true
  record_output: false
usage:
  tracking: true
  limits:
    max_cost_per_turn: 2.00
    max_cost_per_conversation: 20.00
    max_cost_per_day: 50.00
    max_cost_per_month: 500.00
    max_tokens_per_turn: 80000
    max_requests_per_turn: 100
  warnings:
    remaining_percent: 15
    remaining_credit: 20.00
  on_budget_exceeded: stop
  on_usage_unavailable: stop
---
You automate repetitive configuration and verification tasks on lab devices in
the attached session. Verify each change after you apply it, and never reboot,
reload, erase, or factory-reset a device.
";

/// Every preset in display order. `custom` reuses the shipped conservative
/// template so the baseline cannot drift from Settings → AI Agent.
pub(crate) fn policy_presets() -> Vec<PolicyPresetView> {
    vec![
        PolicyPresetView {
            id: "observer",
            label: "Observer",
            summary: "Read-only monitoring. No approvals and no configuration changes; only inspection commands are allowed.",
            markdown: OBSERVER_PRESET.to_string(),
        },
        PolicyPresetView {
            id: "diagnostics",
            label: "Diagnostics",
            summary: "Troubleshooting with approvals. Read-only checks run freely; configuration, service, and file writes ask first.",
            markdown: DIAGNOSTICS_PRESET.to_string(),
        },
        PolicyPresetView {
            id: "network-operator",
            label: "Network operator",
            summary: "Day-to-day operator help. Reads run freely, changes ask once per session, and commits, saves, and reloads stay denied.",
            markdown: NETWORK_OPERATOR_PRESET.to_string(),
        },
        PolicyPresetView {
            id: "restricted-production",
            label: "Restricted production",
            summary: "Change-controlled production. Every command needs approval, writes are denied, MCP is off, and limits are tight.",
            markdown: RESTRICTED_PRODUCTION_PRESET.to_string(),
        },
        PolicyPresetView {
            id: "lab-automation",
            label: "Lab automation",
            summary: "Unattended lab work. Configuration and service changes run automatically; reboot, reload, erase, and format stay denied.",
            markdown: LAB_AUTOMATION_PRESET.to_string(),
        },
        PolicyPresetView {
            id: CUSTOM_PRESET_ID,
            label: "Custom",
            summary: "Conservative starting point. Read-only rules are explicit, writes ask, destructive commands are denied, and every control stays editable.",
            markdown: INSTRUCTIONS_TEMPLATE.to_string(),
        },
    ]
}

#[tauri::command]
pub(crate) fn agent_policy_presets() -> Vec<PolicyPresetView> {
    policy_presets()
}

// ---------------------------------------------------------------------------
// Inspect (parse for the visual editor)
// ---------------------------------------------------------------------------

/// Result of parsing `agent.md` for the visual editor. `body` is the Markdown
/// after the closing `---`, kept so the editor can write it back unchanged.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PolicyInspectView {
    pub(crate) ok: bool,
    pub(crate) error: Option<String>,
    pub(crate) report: Option<PolicyReport>,
    pub(crate) body: String,
}

pub(crate) fn inspect_policy(text: &str) -> PolicyInspectView {
    match AgentPolicy::parse(text) {
        Ok(policy) => PolicyInspectView {
            ok: true,
            error: None,
            report: Some(policy.report()),
            body: policy.instructions().to_string(),
        },
        Err(error) => PolicyInspectView {
            ok: false,
            error: Some(error.to_string()),
            report: None,
            body: String::new(),
        },
    }
}

/// Parse a draft or saved policy without writing anything.
#[tauri::command]
pub(crate) fn agent_policy_inspect(text: String) -> PolicyInspectView {
    inspect_policy(&text)
}

// ---------------------------------------------------------------------------
// Command simulator
// ---------------------------------------------------------------------------

/// Which entry point is being simulated. `Agent` is the in-app model; `Mcp`
/// is an external MCP client.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum SimulatorChannel {
    Agent,
    Mcp,
}

/// A simulator request from Settings. Every field except `text` and `target`
/// is optional so the operator can test a command, a tool, or an MCP call on
/// its own. Nothing is sent anywhere: this is a pure evaluation.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SimulateRequest {
    pub(crate) text: String,
    pub(crate) target: SimulatorChannel,
    #[serde(default)]
    pub(crate) command: Option<String>,
    #[serde(default)]
    pub(crate) platform: Option<Platform>,
    #[serde(default)]
    pub(crate) tool: Option<String>,
    #[serde(default)]
    pub(crate) shared_session: Option<bool>,
    /// Optional saved device id whose inherited folder and device policies are
    /// layered over the draft policy.
    #[serde(default)]
    pub(crate) device: Option<String>,
    /// Evaluate only the selected saved device's inherited restrictions and
    /// ignore the draft policy (`true`), or evaluate the draft as the global
    /// policy plus those restrictions (`false`, the default).
    #[serde(default)]
    pub(crate) standalone: bool,
}

/// Local restrictions resolved for one simulated saved device. The chain is
/// ordered outermost folder to innermost folder and ends with the device, as
/// produced by [`ScopedPolicyStore::chain_for`].
#[derive(Clone, Debug)]
pub(crate) struct SimulatorScope {
    pub(crate) device: Uuid,
    pub(crate) folder: Option<String>,
    pub(crate) chain: Vec<(String, AgentPolicy)>,
    /// A local store or policy error. When present the simulation fails closed.
    pub(crate) error: Option<String>,
}

/// Which saved device restrictions were applied to a simulation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SimulatedScopeView {
    pub(crate) device: Uuid,
    pub(crate) folder: Option<String>,
    /// Local policy keys that were actually applied, outermost folder first.
    pub(crate) keys: Vec<String>,
    /// True when only the saved local restrictions were evaluated.
    pub(crate) standalone: bool,
    pub(crate) error: Option<String>,
}

/// Explainable answers from the real evaluator for one simulated call.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SimulateResponse {
    pub(crate) ok: bool,
    pub(crate) policy_error: Option<String>,
    pub(crate) version: Option<u32>,
    pub(crate) channel: SimulatorChannel,
    pub(crate) platform: Option<Platform>,
    pub(crate) command: Option<Decision>,
    pub(crate) tool: Option<Decision>,
    pub(crate) session: Option<Decision>,
    pub(crate) mcp: Option<Decision>,
    /// Saved device and inherited folder restrictions included in this call,
    /// or `None` for a draft-only (standalone) simulation.
    pub(crate) scope: Option<SimulatedScopeView>,
    /// Strictest verdict across every check that was evaluated.
    pub(crate) effective: Option<Verdict>,
}

fn strictest<'a, I: IntoIterator<Item = &'a Decision>>(decisions: I) -> Option<Verdict> {
    let mut verdict: Option<Verdict> = None;
    for decision in decisions {
        verdict = Some(match verdict {
            None => decision.verdict,
            Some(current) => match (current, decision.verdict) {
                (Verdict::Deny, _) | (_, Verdict::Deny) => Verdict::Deny,
                (Verdict::Ask, _) | (_, Verdict::Ask) => Verdict::Ask,
                _ => Verdict::Allow,
            },
        });
    }
    verdict
}

/// A bare allow decision, matching `agent_scope`'s local-only base.
fn bare_local_decision() -> Decision {
    Decision {
        verdict: Verdict::Allow,
        reasons: Vec::new(),
        capabilities: Vec::new(),
        classification: ClassificationStatus::Known,
        platform: None,
        tool: None,
        command: None,
    }
}

/// Fail closed when a local policy or the local store cannot be evaluated.
/// Production blocks the action with this message; the simulator exposes the
/// same denial instead of ignoring the broken scope.
fn fail_closed_decision(mut decision: Decision, reason: &str) -> Decision {
    decision.verdict = Verdict::Deny;
    decision.reasons.push(DecisionReason {
        code: "scope_restriction",
        detail: format!("Blocked by a device or folder policy: {reason}"),
    });
    decision
}

/// Global (or local-only) command decision followed by every local layer in
/// inheritance order. Mirrors `agent_scope`'s command chain evaluation, using
/// the same `restrict_decision` merge so only a stricter verdict wins.
fn restricted_command_decision(
    base: Option<&AgentPolicy>,
    chain: &[(String, AgentPolicy)],
    command: &str,
    context: &EvaluationContext,
) -> Decision {
    let mut decision = match base {
        Some(global) => {
            let mut decision = global.evaluate_command(command, context);
            // `AgentPolicy::evaluate_command` reports an approval as the bare
            // `Allow` verdict for version 1 documents; the legacy decision
            // table still knows it is `Ask`. Keep the simulator faithful to
            // the version 1 command decision until the policy module lifts it.
            if global.version() == 1 && global.evaluate(command) == CommandVerdict::Ask {
                decision.verdict = Verdict::Ask;
            }
            decision
        }
        None => {
            let mut decision = bare_local_decision();
            decision.command = Some(command.to_string());
            decision.tool = Some(AgentTool::RunCommand.as_str().to_string());
            decision
        }
    };
    for (label, policy) in chain {
        let extra = policy.evaluate_command(command, context);
        decision = restrict_decision(decision, label, &extra);
    }
    decision
}

fn restricted_tool_decision(
    base: Option<&AgentPolicy>,
    chain: &[(String, AgentPolicy)],
    tool: AgentTool,
) -> Decision {
    let mut decision = match base {
        Some(global) => global.evaluate_tool(tool),
        None => {
            let mut decision = bare_local_decision();
            decision.tool = Some(tool.as_str().to_string());
            decision
        }
    };
    for (label, policy) in chain {
        let extra = policy.evaluate_tool(tool);
        decision = restrict_decision(decision, label, &extra);
    }
    decision
}

fn restricted_mcp_decision(
    base: Option<&AgentPolicy>,
    chain: &[(String, AgentPolicy)],
    shared_session: bool,
) -> Decision {
    let mut decision = match base {
        Some(global) => global.evaluate_mcp(shared_session),
        None => bare_local_decision(),
    };
    for (label, policy) in chain {
        let extra = policy.evaluate_mcp(shared_session);
        decision = restrict_decision(decision, label, &extra);
    }
    decision
}

pub(crate) fn simulate_policy(request: &SimulateRequest) -> Result<SimulateResponse, String> {
    simulate_policy_with_scope(request, None)
}

/// Evaluate a simulator request, optionally with local restrictions resolved
/// for a real saved device. `standalone` requests evaluate only `scope`'s
/// chain and ignore `request.text`; otherwise the parsed draft is the global
/// policy and every local layer can only restrict it further.
pub(crate) fn simulate_policy_with_scope(
    request: &SimulateRequest,
    scope: Option<&SimulatorScope>,
) -> Result<SimulateResponse, String> {
    let standalone = request.standalone;
    let device_requested = request
        .device
        .as_deref()
        .map(str::trim)
        .is_some_and(|value| !value.is_empty());
    if standalone && !device_requested {
        return Err(
            "Choose a saved device to evaluate its local restrictions in standalone mode.".into(),
        );
    }
    if device_requested && scope.is_none() {
        return Err("The selected saved device's local restrictions were not resolved.".into());
    }

    let scope_view = scope.map(|scope| SimulatedScopeView {
        device: scope.device,
        folder: scope.folder.clone(),
        keys: scope.chain.iter().map(|(key, _)| key.clone()).collect(),
        standalone,
        error: scope.error.clone(),
    });
    let response_base =
        |ok: bool, policy_error: Option<String>, version: Option<u32>| -> SimulateResponse {
            SimulateResponse {
                ok,
                policy_error,
                version,
                channel: request.target,
                platform: request.platform,
                command: None,
                tool: None,
                session: None,
                mcp: None,
                scope: scope_view.clone(),
                effective: None,
            }
        };

    let parsed = if standalone {
        None
    } else {
        match AgentPolicy::parse(&request.text) {
            Ok(policy) => Some(policy),
            Err(error) => return Ok(response_base(false, Some(error.to_string()), None)),
        }
    };
    let policy = parsed.as_ref();
    let mut response = response_base(true, None, policy.map(AgentPolicy::version));

    let chain: &[(String, AgentPolicy)] = scope.map(|scope| scope.chain.as_slice()).unwrap_or(&[]);
    let scope_error = scope.and_then(|scope| scope.error.as_deref());

    if let Some(raw_tool) = request.tool.as_deref() {
        let Some(tool) = AgentTool::parse(raw_tool) else {
            return Err(format!("Unknown simulator tool '{raw_tool}'."));
        };
        let decision = restricted_tool_decision(policy, chain, tool);
        response.tool = Some(match scope_error {
            Some(error) => fail_closed_decision(decision, error),
            None => decision,
        });
    }

    if let Some(command) = request.command.as_deref() {
        let context = EvaluationContext::new(request.platform);
        // Always evaluate the command itself, even when the selected tool is
        // run_command: the command decision explains patterns, capabilities
        // and classification on top of the tool gate.
        let decision = restricted_command_decision(policy, chain, command, &context);
        response.command = Some(match scope_error {
            Some(error) => fail_closed_decision(decision, error),
            None => decision,
        });
    }

    match request.target {
        SimulatorChannel::Agent => {
            if !standalone && let Some(policy) = policy {
                // A simulated agent turn always has the attached primary
                // session and never broadcasts. Local scope does not add a
                // session-target layer, but a broken local store fails
                // closed for the call.
                let decision = policy.evaluate_session_targets(1, false);
                response.session = Some(match scope_error {
                    Some(error) => fail_closed_decision(decision, error),
                    None => decision,
                });
            }
        }
        SimulatorChannel::Mcp => {
            // `shared_session` means the request targets a session that is
            // shared with MCP; the default is shared.
            let decision =
                restricted_mcp_decision(policy, chain, request.shared_session.unwrap_or(true));
            response.mcp = Some(match scope_error {
                Some(error) => fail_closed_decision(decision, error),
                None => decision,
            });
        }
    }

    response.effective = strictest(
        response
            .command
            .iter()
            .chain(response.tool.iter())
            .chain(response.session.iter())
            .chain(response.mcp.iter()),
    );
    Ok(response)
}

/// Load the saved device's inherited folder chain and device policy from the
/// local scoped policy store. Missing devices are request errors; broken local
/// policies become a fail-closed scope error the simulation reports.
fn resolve_simulator_scope(directory: &Path, raw_device: &str) -> Result<SimulatorScope, String> {
    let device = Uuid::parse_str(raw_device.trim())
        .map_err(|_| format!("'{raw_device}' is not a valid saved device id."))?;
    let profiles = Profiles::new(directory.to_path_buf());
    let devices = profiles
        .device_directory()
        .map_err(|reason| format!("Could not load the saved devices: {reason}"))?;
    let Some((_, _, folder)) = devices.into_iter().find(|(id, _, _)| *id == device) else {
        return Err("The selected saved device was not found in the device library.".into());
    };
    let folder = if folder.trim().is_empty() {
        None
    } else {
        Some(folder)
    };
    let store = ScopedPolicyStore::new(directory.to_path_buf());
    match store.chain_for(Some(device), folder.as_deref()) {
        Ok(chain) => Ok(SimulatorScope {
            device,
            folder,
            chain,
            error: None,
        }),
        Err(reason) => Ok(SimulatorScope {
            device,
            folder,
            chain: Vec::new(),
            error: Some(reason),
        }),
    }
}

/// Evaluate a draft policy for one simulated call, optionally together with a
/// real saved device's inherited folder and device restrictions. Nothing is
/// executed and no file is written.
#[tauri::command]
pub(crate) fn agent_policy_simulate(
    app: AppHandle,
    request: SimulateRequest,
) -> Result<SimulateResponse, String> {
    let directory = app.state::<AgentState>().store().directory().to_owned();
    let scope = match request
        .device
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        Some(device) => Some(resolve_simulator_scope(&directory, device)?),
        None => None,
    };
    simulate_policy_with_scope(&request, scope.as_ref())
}

// ---------------------------------------------------------------------------
// Version 1 migration preview
// ---------------------------------------------------------------------------

/// Preview of converting a version 1 document to version 2. `markdown` is
/// populated only when the conversion is valid and lossless; the operator
/// chooses whether to apply it to the editor draft, and saving stays separate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MigrationPreview {
    pub(crate) applicable: bool,
    pub(crate) from_version: u32,
    pub(crate) to_version: u32,
    pub(crate) markdown: Option<String>,
    pub(crate) changes: Vec<String>,
    pub(crate) error: Option<String>,
}

fn migration(
    inapplicable_from: u32,
    error: Option<String>,
    changes: Vec<String>,
) -> MigrationPreview {
    MigrationPreview {
        applicable: false,
        from_version: inapplicable_from,
        to_version: 2,
        markdown: None,
        changes,
        error,
    }
}

/// Write a pattern the way the strict parser reads it back. Quoted strings
/// have no escapes, so the quote character must be absent from the pattern;
/// a bare value is used only when it is safe from comment stripping.
fn quote_pattern(pattern: &str) -> Option<String> {
    if !pattern.contains('"') {
        return Some(format!("\"{pattern}\""));
    }
    if !pattern.contains('\'') {
        return Some(format!("'{pattern}'"));
    }
    let has_comment = pattern.match_indices('#').any(|(index, _)| {
        pattern[..index]
            .chars()
            .next_back()
            .is_some_and(char::is_whitespace)
    });
    let trimmed = pattern.trim() == pattern;
    let starts_quote = pattern.starts_with('"') || pattern.starts_with('\'');
    if !pattern.is_empty() && !has_comment && trimmed && !starts_quote {
        Some(pattern.to_string())
    } else {
        None
    }
}

fn push_pattern_list(out: &mut String, key: &str, items: &[String]) -> Result<(), String> {
    if items.is_empty() {
        out.push_str(&format!("  {key}: []\n"));
        return Ok(());
    }
    out.push_str(&format!("  {key}:\n"));
    for item in items {
        let quoted = quote_pattern(item).ok_or_else(|| {
            format!(
                "The version 1 pattern {item:?} cannot be written with the version 2 quoting rules."
            )
        })?;
        out.push_str(&format!("    - {quoted}\n"));
    }
    Ok(())
}

fn push_usage_limits(out: &mut String, limits: &crate::agent_policy::UsageLimits) {
    let mut push = |key: &str, value: Option<f64>| {
        if let Some(value) = value {
            out.push_str(&format!("    {key}: {value}\n"));
        }
    };
    push("max_cost_per_turn", limits.max_cost_per_turn);
    push(
        "max_cost_per_conversation",
        limits.max_cost_per_conversation,
    );
    push("max_cost_per_day", limits.max_cost_per_day);
    push("max_cost_per_month", limits.max_cost_per_month);
    drop(push);
    if let Some(value) = limits.max_tokens_per_turn {
        out.push_str(&format!("    max_tokens_per_turn: {value}\n"));
    }
    if let Some(value) = limits.max_requests_per_turn {
        out.push_str(&format!("    max_requests_per_turn: {value}\n"));
    }
}

/// Render the effective settings of a parsed policy as a full version 2
/// document with `body` after the closing delimiter. Used by the migration
/// preview; the result re-parses to the same [`PolicyReport`].
fn render_v2_document(report: &PolicyReport, body: &str) -> Result<String, String> {
    let mut out = String::new();
    out.push_str("---\n");
    out.push_str("version: 2\n");
    out.push_str(&format!("autonomy: {}\n", report.autonomy));
    out.push_str("tools:\n");
    out.push_str(&format!(
        "  read_terminal: {}\n",
        report.tools.read_terminal.as_str()
    ));
    out.push_str(&format!(
        "  device_identity: {}\n",
        report.tools.device_identity.as_str()
    ));
    out.push_str(&format!(
        "  run_command: {}\n",
        report.tools.run_command.as_str()
    ));
    out.push_str("capabilities:\n");
    out.push_str(&format!(
        "  diagnostics: {}\n",
        report.capabilities.diagnostics.as_str()
    ));
    out.push_str(&format!(
        "  configuration_read: {}\n",
        report.capabilities.configuration_read.as_str()
    ));
    out.push_str(&format!(
        "  configuration_write: {}\n",
        report.capabilities.configuration_write.as_str()
    ));
    out.push_str(&format!(
        "  filesystem_read: {}\n",
        report.capabilities.filesystem_read.as_str()
    ));
    out.push_str(&format!(
        "  filesystem_write: {}\n",
        report.capabilities.filesystem_write.as_str()
    ));
    out.push_str(&format!(
        "  service_control: {}\n",
        report.capabilities.service_control.as_str()
    ));
    out.push_str(&format!(
        "  destructive: {}\n",
        report.capabilities.destructive.as_str()
    ));
    out.push_str("commands:\n");
    out.push_str(&format!(
        "  default: {}\n",
        report.commands.default.as_str()
    ));
    push_pattern_list(&mut out, "allow", &report.commands.allow)?;
    push_pattern_list(&mut out, "ask", &report.commands.ask)?;
    push_pattern_list(&mut out, "deny", &report.commands.deny)?;
    out.push_str("sessions:\n");
    out.push_str(&format!(
        "  require_attachment: {}\n",
        report.sessions.require_attachment
    ));
    out.push_str(&format!(
        "  allow_broadcast: {}\n",
        report.sessions.allow_broadcast
    ));
    out.push_str(&format!("  max_targets: {}\n", report.sessions.max_targets));
    out.push_str("approvals:\n");
    out.push_str(&format!(
        "  default_scope: {}\n",
        report.approvals.default_scope.as_str()
    ));
    out.push_str(&format!(
        "  timeout_seconds: {}\n",
        report.approvals.timeout_seconds
    ));
    out.push_str(&format!(
        "  max_lifetime_minutes: {}\n",
        report.approvals.max_lifetime_minutes
    ));
    out.push_str(&format!(
        "  share_between_agents: {}\n",
        report.approvals.share_between_agents
    ));
    out.push_str("limits:\n");
    out.push_str(&format!(
        "  commands_per_turn: {}\n",
        report.limits.commands_per_turn
    ));
    out.push_str(&format!(
        "  commands_per_minute: {}\n",
        report.limits.commands_per_minute
    ));
    out.push_str(&format!(
        "  max_output_bytes: {}\n",
        report.limits.max_output_bytes
    ));
    out.push_str("privacy:\n");
    out.push_str(&format!(
        "  redact_secrets: {}\n",
        report.privacy.redact_secrets
    ));
    out.push_str(&format!(
        "  sensitive_output: {}\n",
        report.privacy.sensitive_output.as_str()
    ));
    out.push_str(&format!("  anonymize: {}\n", report.privacy.anonymize));
    out.push_str("mcp:\n");
    out.push_str(&format!("  enabled: {}\n", report.mcp.enabled));
    out.push_str(&format!(
        "  shared_sessions_only: {}\n",
        report.mcp.shared_sessions_only
    ));
    if let Some(connections) = &report.connections {
        out.push_str("connections:\n");
        out.push_str(&format!(
            "  list_devices: {}\n",
            connections.list_devices.as_str()
        ));
        out.push_str(&format!(
            "  open_session: {}\n",
            connections.open_session.as_str()
        ));
        out.push_str(&format!(
            "  close_session: {}\n",
            connections.close_session.as_str()
        ));
        out.push_str(&format!(
            "  reconnect_session: {}\n",
            connections.reconnect_session.as_str()
        ));
        out.push_str(&format!(
            "  max_concurrent_sessions: {}\n",
            connections.max_concurrent_sessions
        ));
        out.push_str(&format!(
            "  agent_owned_only: {}\n",
            connections.agent_owned_only
        ));
    }
    out.push_str("audit:\n");
    out.push_str(&format!("  enabled: {}\n", report.audit.enabled));
    out.push_str(&format!(
        "  record_output: {}\n",
        report.audit.record_output
    ));
    out.push_str("usage:\n");
    out.push_str(&format!("  tracking: {}\n", report.usage.tracking));
    out.push_str("  limits:\n");
    push_usage_limits(&mut out, &report.usage.limits);
    out.push_str("  warnings:\n");
    if let Some(percent) = report.usage.warnings.remaining_percent {
        out.push_str(&format!("    remaining_percent: {percent}\n"));
    }
    if let Some(credit) = report.usage.warnings.remaining_credit {
        out.push_str(&format!("    remaining_credit: {credit}\n"));
    }
    out.push_str("  on_budget_exceeded: stop\n");
    out.push_str(&format!(
        "  on_usage_unavailable: {}\n",
        report.usage.on_usage_unavailable.as_str()
    ));
    out.push_str("---\n");
    out.push_str(body);
    Ok(out)
}

fn default_clause(value: crate::agent_policy::Permission) -> &'static str {
    match value {
        crate::agent_policy::Permission::Allow => "allow",
        crate::agent_policy::Permission::Ask => "ask",
        crate::agent_policy::Permission::Deny => "deny",
    }
}

/// Build a preview of migrating `text` from schema version 1 to version 2.
/// The source text is never modified; version 2 and invalid documents return
/// an inapplicable preview with an explanation.
pub(crate) fn migration_preview(text: &str) -> MigrationPreview {
    let policy = match AgentPolicy::parse(text) {
        Ok(policy) => policy,
        Err(error) => return migration(0, Some(error.to_string()), Vec::new()),
    };
    if policy.version() != 1 {
        return migration(
            policy.version(),
            None,
            vec!["This policy already uses schema version 2; no migration is needed.".to_string()],
        );
    }

    let report = policy.report();
    let body = policy.instructions();
    let markdown = match render_v2_document(&report, body) {
        Ok(markdown) => markdown,
        Err(message) => return migration(1, Some(message), Vec::new()),
    };

    // The preview must be lossless: it has to re-parse to the same effective
    // settings and keep the Markdown body byte for byte.
    let check = match AgentPolicy::parse(&markdown) {
        Ok(parsed) => parsed,
        Err(error) => {
            return migration(
                1,
                Some(format!(
                    "The generated version 2 policy did not validate: {error}"
                )),
                Vec::new(),
            );
        }
    };
    // The migrated document is version 2 by definition, so compare every
    // other field against the version 1 policy's effective report.
    let mut expected = report.clone();
    expected.version = 2;
    if check.report() != expected || check.instructions() != body || check.version() != 2 {
        return migration(
            1,
            Some(
                "The generated version 2 policy does not match the version 1 behaviour; migration was stopped."
                    .to_string(),
            ),
            Vec::new(),
        );
    }

    let tools = format!(
        "read_terminal {}, device_identity {}, run_command {}",
        report.tools.read_terminal.as_str(),
        report.tools.device_identity.as_str(),
        report.tools.run_command.as_str()
    );
    let changes = vec![
        "Schema: version 1 becomes version 2.".to_string(),
        format!("Tools: the version 1 tools list becomes explicit permissions ({tools})."),
        format!(
            "Unmatched commands: the default becomes {} (from the version 1 '{}' autonomy).",
            default_clause(report.commands.default),
            report.autonomy
        ),
        format!(
            "Command rules copied unchanged: {} allow, {} ask, {} deny patterns.",
            report.commands.allow.len(),
            report.commands.ask.len(),
            report.commands.deny.len()
        ),
        "Added the conservative defaults for capabilities, sessions, approvals, limits, privacy, MCP, audit and usage.".to_string(),
        format!(
            "Instructions Markdown after the closing delimiter preserved unchanged ({} characters).",
            body.chars().count()
        ),
    ];

    MigrationPreview {
        applicable: true,
        from_version: 1,
        to_version: 2,
        markdown: Some(markdown),
        changes,
        error: None,
    }
}

/// Preview converting a version 1 `agent.md` to version 2. Nothing is written
/// and the loaded file is not touched.
#[tauri::command]
pub(crate) fn agent_policy_migration_preview(text: String) -> MigrationPreview {
    migration_preview(&text)
}

#[cfg(test)]
#[path = "agent_policy_editor_tests.rs"]
mod tests;
