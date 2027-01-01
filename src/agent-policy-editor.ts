import { agentScopeStatus } from "./desktop";
import type {
  AgentInstructions,
  AgentPolicyAutonomy,
  AgentPolicyInspect,
  AgentPolicyMigrationPreview,
  AgentPolicyPermission,
  AgentPolicyPreset,
  AgentPolicyReport,
  AgentPolicySimulateRequest,
  AgentPolicySimulateResponse,
  AgentPolicySimulatorChannel,
  AgentPolicySimulatorTool,
  AgentStatus,
  ScopeStatusView,
} from "./desktop";

// ---------------------------------------------------------------------------
// Option tables shared with the markup
// ---------------------------------------------------------------------------

export const AGENT_POLICY_PERMISSIONS: ReadonlyArray<{ value: AgentPolicyPermission; label: string }> = [
  { value: "allow", label: "Allow" },
  { value: "ask", label: "Ask" },
  { value: "deny", label: "Deny" },
];

export const AGENT_POLICY_AUTONOMIES: ReadonlyArray<{ value: AgentPolicyAutonomy; label: string }> = [
  { value: "read-only", label: "Read-only" },
  { value: "confirm", label: "Confirm" },
  { value: "auto", label: "Auto" },
];

export const AGENT_POLICY_SENSITIVITY: ReadonlyArray<{ value: "allow" | "ask" | "redact"; label: string }> = [
  { value: "allow", label: "Allow" },
  { value: "ask", label: "Ask" },
  { value: "redact", label: "Redact" },
];

export const AGENT_POLICY_APPROVAL_SCOPES: ReadonlyArray<{ value: "once" | "session"; label: string }> = [
  { value: "once", label: "Once" },
  { value: "session", label: "Session" },
];

export const AGENT_POLICY_UNAVAILABLE_ACTIONS: ReadonlyArray<{ value: "ask" | "stop"; label: string }> = [
  { value: "ask", label: "Ask" },
  { value: "stop", label: "Stop" },
];

export const AGENT_POLICY_SIMULATOR_TOOLS: ReadonlyArray<{ value: AgentPolicySimulatorTool; label: string }> = [
  { value: "run_command", label: "run_command (run a command)" },
  { value: "read_terminal", label: "read_terminal (read terminal output)" },
  { value: "device_identity", label: "device_identity (detect the device)" },
];

export const AGENT_POLICY_SIMULATOR_PLATFORMS: ReadonlyArray<{ value: string; label: string }> = [
  { value: "", label: "Unknown platform" },
  { value: "show-cli", label: "show-style CLI" },
  { value: "display-cli", label: "display-style CLI" },
  { value: "shell", label: "shell" },
];

export function agentPolicyPermissionLabel(permission: AgentPolicyPermission): string {
  return AGENT_POLICY_PERMISSIONS.find((entry) => entry.value === permission)?.label ?? permission;
}

export function agentPolicyVerdictLabel(permission: AgentPolicyPermission): string {
  if (permission === "allow") return "Allowed automatically";
  if (permission === "ask") return "Approval required";
  return "Denied";
}

// ---------------------------------------------------------------------------
// Document helpers
// ---------------------------------------------------------------------------

export interface AgentDocumentParts {
  /** Frontmatter between the two delimiter lines, or null when there is none. */
  frontmatter: string | null;
  /** Everything after the closing delimiter line, verbatim. */
  body: string;
}

/**
 * Split an `agent.md` into frontmatter and the Markdown body using the same
 * delimiter rules as the backend parser: the first line must be `---`, and
 * the next line whose trimmed text is `---` closes the block. The body keeps
 * every byte after that closing line's newline.
 */
export function splitAgentDocument(text: string): AgentDocumentParts {
  const open = /^[ \t]*---[ \t]*(?:\r?\n|$)/.exec(text);
  if (!open) return { frontmatter: null, body: "" };
  const rest = text.slice(open[0].length);
  const close = /^[ \t]*---[ \t]*(?:\r?\n|$)/m.exec(rest);
  if (!close) return { frontmatter: null, body: "" };
  return {
    frontmatter: rest.slice(0, close.index),
    body: rest.slice(close.index + close[0].length),
  };
}

/**
 * Apply a preset's frontmatter while preserving the current document's
 * Markdown body. When the current body is empty the preset's own body is used.
 */
export function applyAgentPolicyPreset(presetMarkdown: string, currentText: string): string {
  const preset = splitAgentDocument(presetMarkdown);
  if (preset.frontmatter === null) return presetMarkdown;
  const current = splitAgentDocument(currentText);
  const keepPresetBody = current.frontmatter === null || current.body.trim() === "";
  const frontmatter = preset.frontmatter.endsWith("\n") ? preset.frontmatter : `${preset.frontmatter}\n`;
  const body = keepPresetBody ? preset.body : current.body;
  return `---\n${frontmatter}---\n${body}`;
}

/**
 * Quote one command pattern so the strict parser reads it back unchanged.
 * Quoted scalars have no escapes, so the quote character must be absent from
 * the pattern; a bare value is safe only without a whitespace-preceded `#`.
 */
export function quoteAgentPolicyPattern(pattern: string): string | null {
  if (!pattern.includes('"')) return `"${pattern}"`;
  if (!pattern.includes("'")) return `'${pattern}'`;
  let hasComment = false;
  for (let index = 1; index < pattern.length; index += 1) {
    if (pattern[index] === "#" && /\s/.test(pattern[index - 1] ?? "")) {
      hasComment = true;
      break;
    }
  }
  if (
    pattern.length > 0 &&
    !hasComment &&
    pattern.trim() === pattern &&
    !pattern.startsWith('"') &&
    !pattern.startsWith("'")
  ) {
    return pattern;
  }
  return null;
}

// ---------------------------------------------------------------------------
// Form state
// ---------------------------------------------------------------------------

type PermissionField =
  | "readTerminal"
  | "deviceIdentity"
  | "runCommand"
  | "diagnostics"
  | "configurationRead"
  | "configurationWrite"
  | "filesystemRead"
  | "filesystemWrite"
  | "serviceControl"
  | "destructive";

/** Every editable policy value, held as text so invalid input can be shown. */
export interface AgentPolicyFormState {
  autonomy: AgentPolicyAutonomy;
  tools: Record<"readTerminal" | "deviceIdentity" | "runCommand", AgentPolicyPermission>;
  capabilities: Record<Exclude<PermissionField, "readTerminal" | "deviceIdentity" | "runCommand">, AgentPolicyPermission>;
  commands: {
    default: AgentPolicyPermission;
    allow: string;
    ask: string;
    deny: string;
  };
  sessions: {
    requireAttachment: boolean;
    allowBroadcast: boolean;
    maxTargets: string;
  };
  approvals: {
    defaultScope: "once" | "session";
    timeoutSeconds: string;
    maxLifetimeMinutes: string;
  };
  limits: {
    commandsPerTurn: string;
    commandsPerMinute: string;
    maxOutputBytes: string;
  };
  privacy: {
    redactSecrets: boolean;
    sensitiveOutput: "allow" | "ask" | "redact";
    anonymize: boolean;
  };
  mcp: {
    enabled: boolean;
    sharedSessionsOnly: boolean;
  };
  connections: {
    enabled: boolean;
    listDevices: AgentPolicyPermission;
    openSession: AgentPolicyPermission;
    closeSession: AgentPolicyPermission;
    reconnectSession: AgentPolicyPermission;
    maxConcurrentSessions: string;
  };
  audit: {
    enabled: boolean;
  };
  usage: {
    tracking: boolean;
    limits: {
      maxCostPerTurn: string;
      maxCostPerConversation: string;
      maxCostPerDay: string;
      maxCostPerMonth: string;
      maxTokensPerTurn: string;
      maxRequestsPerTurn: string;
    };
    warnings: {
      remainingPercent: string;
      remainingCredit: string;
    };
    onUsageUnavailable: "ask" | "stop";
  };
}

function optionalNumberText(value: number | null): string {
  return value === null ? "" : String(value);
}

/** Initial form state from the backend's parsed report. */
export function stateFromReport(report: AgentPolicyReport): AgentPolicyFormState {
  return {
    autonomy: report.autonomy,
    tools: {
      readTerminal: report.tools.readTerminal,
      deviceIdentity: report.tools.deviceIdentity,
      runCommand: report.tools.runCommand,
    },
    capabilities: {
      diagnostics: report.capabilities.diagnostics,
      configurationRead: report.capabilities.configurationRead,
      configurationWrite: report.capabilities.configurationWrite,
      filesystemRead: report.capabilities.filesystemRead,
      filesystemWrite: report.capabilities.filesystemWrite,
      serviceControl: report.capabilities.serviceControl,
      destructive: report.capabilities.destructive,
    },
    commands: {
      default: report.commands.default,
      allow: report.commands.allow.join("\n"),
      ask: report.commands.ask.join("\n"),
      deny: report.commands.deny.join("\n"),
    },
    sessions: {
      requireAttachment: report.sessions.requireAttachment,
      allowBroadcast: report.sessions.allowBroadcast,
      maxTargets: String(report.sessions.maxTargets),
    },
    approvals: {
      defaultScope: report.approvals.defaultScope,
      timeoutSeconds: String(report.approvals.timeoutSeconds),
      maxLifetimeMinutes: String(report.approvals.maxLifetimeMinutes),
    },
    limits: {
      commandsPerTurn: String(report.limits.commandsPerTurn),
      commandsPerMinute: String(report.limits.commandsPerMinute),
      maxOutputBytes: String(report.limits.maxOutputBytes),
    },
    privacy: {
      redactSecrets: report.privacy.redactSecrets,
      sensitiveOutput: report.privacy.sensitiveOutput,
      anonymize: report.privacy.anonymize,
    },
    mcp: {
      enabled: report.mcp.enabled,
      sharedSessionsOnly: report.mcp.sharedSessionsOnly,
    },
    connections: {
      enabled: Boolean(report.connections),
      listDevices: report.connections?.listDevices ?? "deny",
      openSession: report.connections?.openSession ?? "deny",
      closeSession: report.connections?.closeSession ?? "deny",
      reconnectSession: report.connections?.reconnectSession ?? "deny",
      maxConcurrentSessions: String(report.connections?.maxConcurrentSessions ?? 1),
    },
    audit: {
      enabled: report.audit.enabled,
    },
    usage: {
      tracking: report.usage.tracking,
      limits: {
        maxCostPerTurn: optionalNumberText(report.usage.limits.maxCostPerTurn),
        maxCostPerConversation: optionalNumberText(report.usage.limits.maxCostPerConversation),
        maxCostPerDay: optionalNumberText(report.usage.limits.maxCostPerDay),
        maxCostPerMonth: optionalNumberText(report.usage.limits.maxCostPerMonth),
        maxTokensPerTurn: optionalNumberText(report.usage.limits.maxTokensPerTurn),
        maxRequestsPerTurn: optionalNumberText(report.usage.limits.maxRequestsPerTurn),
      },
      warnings: {
        remainingPercent: optionalNumberText(report.usage.warnings.remainingPercent),
        remainingCredit: optionalNumberText(report.usage.warnings.remainingCredit),
      },
      onUsageUnavailable: report.usage.onUsageUnavailable,
    },
  };
}

// ---------------------------------------------------------------------------
// Validation and canonical markdown output
// ---------------------------------------------------------------------------

export type AgentPolicyBuildResult =
  | { ok: true; markdown: string }
  | { ok: false; errors: string[] };

interface JsonReportExtra {
  // Section constants the form does not expose because the backend rejects
  // any other value; kept explicit so the generated document is complete.
  readonly shareBetweenAgents: false;
  readonly recordOutput: false;
  readonly onBudgetExceeded: "stop";
  readonly agentOwnedOnly: true;
}

const FIXED_FIELDS: JsonReportExtra = {
  shareBetweenAgents: false,
  recordOutput: false,
  onBudgetExceeded: "stop",
  agentOwnedOnly: true,
};

function requiredInteger(
  raw: string,
  label: string,
  min: number,
  max: number,
  errors: string[],
): string | null {
  const text = raw.trim();
  if (!/^\d+$/.test(text)) {
    errors.push(`${label} must be a whole number between ${min} and ${max}.`);
    return null;
  }
  const value = Number(text);
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    errors.push(`${label} must be a whole number between ${min} and ${max}.`);
    return null;
  }
  return String(value);
}

function optionalInteger(
  raw: string,
  label: string,
  min: number,
  max: number,
  errors: string[],
): string | null {
  if (raw.trim() === "") return null;
  return requiredInteger(raw, label, min, max, errors);
}

function optionalMoney(raw: string, label: string, errors: string[]): string | null {
  const text = raw.trim();
  if (text === "") return null;
  if (text.length > 24 || !/^\d+(?:\.\d+)?$/.test(text)) {
    errors.push(`${label} must be a non-negative amount like 5 or 5.00.`);
    return null;
  }
  const value = Number(text);
  if (!Number.isFinite(value) || value < 0 || value > 1_000_000_000) {
    errors.push(`${label} must be between 0 and 1000000000.`);
    return null;
  }
  return text;
}

/** Split the textarea into trimmed patterns, reporting parser-level problems. */
export function policyPatternList(
  raw: string,
  label: string,
  errors: string[],
): string[] {
  const patterns: string[] = [];
  for (const line of raw.split(/\r?\n/)) {
    const pattern = line.trim();
    if (pattern === "") continue;
    if (/[\u0000-\u001f\u007f]/.test(pattern)) {
      errors.push(`The ${label} pattern "${pattern}" contains control characters.`);
      continue;
    }
    if ([...pattern].length > 200) {
      errors.push(`A ${label} pattern is longer than 200 characters.`);
      continue;
    }
    patterns.push(pattern);
  }
  if (patterns.length > 200) {
    errors.push(`The ${label} list has more than 200 patterns.`);
  }
  return patterns;
}

function patternBlock(key: string, patterns: string[], label: string, errors: string[]): string {
  if (patterns.length === 0) return `  ${key}: []\n`;
  let out = `  ${key}:\n`;
  for (const pattern of patterns) {
    const quoted = quoteAgentPolicyPattern(pattern);
    if (quoted === null) {
      errors.push(
        `The ${label} pattern ${JSON.stringify(pattern)} cannot be written because it mixes both quote characters with a " #" sequence.`,
      );
      continue;
    }
    out += `    - ${quoted}\n`;
  }
  return out;
}

/**
 * Validate the form and render a complete version 2 `agent.md`: canonical
 * frontmatter followed by `body` exactly as supplied. The fixed sections
 * (approval sharing, audit output, budget action) are always written in their
 * conservative, parser-enforced form.
 */
export function buildAgentPolicyMarkdown(
  state: AgentPolicyFormState,
  body: string,
): AgentPolicyBuildResult {
  const errors: string[] = [];

  const maxTargets = requiredInteger(state.sessions.maxTargets, "Maximum targets", 1, 32, errors);
  const timeoutSeconds = requiredInteger(
    state.approvals.timeoutSeconds,
    "Approval timeout (seconds)",
    5,
    600,
    errors,
  );
  const maxLifetimeMinutes = requiredInteger(
    state.approvals.maxLifetimeMinutes,
    "Approval lifetime (minutes)",
    1,
    1440,
    errors,
  );
  const maxConcurrentSessions = state.connections.enabled
    ? requiredInteger(
        state.connections.maxConcurrentSessions,
        "Maximum concurrent agent sessions",
        1,
        32,
        errors,
      )
    : null;
  const commandsPerTurn = requiredInteger(
    state.limits.commandsPerTurn,
    "Commands per turn",
    1,
    500,
    errors,
  );
  const commandsPerMinute = requiredInteger(
    state.limits.commandsPerMinute,
    "Commands per minute",
    1,
    600,
    errors,
  );
  const maxOutputBytes = requiredInteger(
    state.limits.maxOutputBytes,
    "Maximum output bytes",
    256,
    1_048_576,
    errors,
  );

  const usageLimits: Array<[string, string]> = [];
  const money = (raw: string, label: string, key: string): void => {
    const value = optionalMoney(raw, label, errors);
    if (value !== null) usageLimits.push([key, value]);
  };
  money(state.usage.limits.maxCostPerTurn, "Cost limit per turn", "max_cost_per_turn");
  money(
    state.usage.limits.maxCostPerConversation,
    "Cost limit per conversation",
    "max_cost_per_conversation",
  );
  money(state.usage.limits.maxCostPerDay, "Cost limit per day", "max_cost_per_day");
  money(state.usage.limits.maxCostPerMonth, "Cost limit per month", "max_cost_per_month");
  const tokens = optionalInteger(
    state.usage.limits.maxTokensPerTurn,
    "Token limit per turn",
    1,
    10_000_000,
    errors,
  );
  if (tokens !== null) usageLimits.push(["max_tokens_per_turn", tokens]);
  const requests = optionalInteger(
    state.usage.limits.maxRequestsPerTurn,
    "Request limit per turn",
    1,
    10_000,
    errors,
  );
  if (requests !== null) usageLimits.push(["max_requests_per_turn", requests]);

  const warningPercent = optionalInteger(
    state.usage.warnings.remainingPercent,
    "Low-remaining warning (%)",
    0,
    100,
    errors,
  );
  const warningCredit = optionalMoney(
    state.usage.warnings.remainingCredit,
    "Low-credit warning",
    errors,
  );

  const allow = policyPatternList(state.commands.allow, "allow", errors);
  const ask = policyPatternList(state.commands.ask, "ask", errors);
  const deny = policyPatternList(state.commands.deny, "deny", errors);

  if (errors.length > 0) return { ok: false, errors };

  let out = "---\n";
  out += "version: 2\n";
  out += `autonomy: ${state.autonomy}\n`;

  out += "tools:\n";
  out += `  read_terminal: ${state.tools.readTerminal}\n`;
  out += `  device_identity: ${state.tools.deviceIdentity}\n`;
  out += `  run_command: ${state.tools.runCommand}\n`;

  out += "capabilities:\n";
  out += `  diagnostics: ${state.capabilities.diagnostics}\n`;
  out += `  configuration_read: ${state.capabilities.configurationRead}\n`;
  out += `  configuration_write: ${state.capabilities.configurationWrite}\n`;
  out += `  filesystem_read: ${state.capabilities.filesystemRead}\n`;
  out += `  filesystem_write: ${state.capabilities.filesystemWrite}\n`;
  out += `  service_control: ${state.capabilities.serviceControl}\n`;
  out += `  destructive: ${state.capabilities.destructive}\n`;

  out += "commands:\n";
  out += `  default: ${state.commands.default}\n`;
  out += patternBlock("allow", allow, "allow", errors);
  out += patternBlock("ask", ask, "ask", errors);
  out += patternBlock("deny", deny, "deny", errors);

  out += "sessions:\n";
  out += `  require_attachment: ${state.sessions.requireAttachment}\n`;
  out += `  allow_broadcast: ${state.sessions.allowBroadcast}\n`;
  out += `  max_targets: ${maxTargets}\n`;

  out += "approvals:\n";
  out += `  default_scope: ${state.approvals.defaultScope}\n`;
  out += `  timeout_seconds: ${timeoutSeconds}\n`;
  out += `  max_lifetime_minutes: ${maxLifetimeMinutes}\n`;
  out += `  share_between_agents: ${FIXED_FIELDS.shareBetweenAgents}\n`;

  out += "limits:\n";
  out += `  commands_per_turn: ${commandsPerTurn}\n`;
  out += `  commands_per_minute: ${commandsPerMinute}\n`;
  out += `  max_output_bytes: ${maxOutputBytes}\n`;

  out += "privacy:\n";
  out += `  redact_secrets: ${state.privacy.redactSecrets}\n`;
  out += `  sensitive_output: ${state.privacy.sensitiveOutput}\n`;
  out += `  anonymize: ${state.privacy.anonymize}\n`;

  out += "mcp:\n";
  out += `  enabled: ${state.mcp.enabled}\n`;
  out += `  shared_sessions_only: ${state.mcp.sharedSessionsOnly}\n`;

  if (state.connections.enabled) {
    out += "connections:\n";
    out += `  list_devices: ${state.connections.listDevices}\n`;
    out += `  open_session: ${state.connections.openSession}\n`;
    out += `  close_session: ${state.connections.closeSession}\n`;
    out += `  reconnect_session: ${state.connections.reconnectSession}\n`;
    out += `  max_concurrent_sessions: ${maxConcurrentSessions}\n`;
    out += `  agent_owned_only: ${FIXED_FIELDS.agentOwnedOnly}\n`;
  }

  out += "audit:\n";
  out += `  enabled: ${state.audit.enabled}\n`;
  out += `  record_output: ${FIXED_FIELDS.recordOutput}\n`;

  out += "usage:\n";
  out += `  tracking: ${state.usage.tracking}\n`;
  out += "  limits:\n";
  for (const [key, value] of usageLimits) out += `    ${key}: ${value}\n`;
  out += "  warnings:\n";
  if (warningPercent !== null) out += `    remaining_percent: ${warningPercent}\n`;
  if (warningCredit !== null) out += `    remaining_credit: ${warningCredit}\n`;
  out += `  on_budget_exceeded: ${FIXED_FIELDS.onBudgetExceeded}\n`;
  out += `  on_usage_unavailable: ${state.usage.onUsageUnavailable}\n`;
  out += "---\n";

  if (errors.length > 0) return { ok: false, errors };
  return { ok: true, markdown: `${out}${body}` };
}

// ---------------------------------------------------------------------------
// Simulator presentation
// ---------------------------------------------------------------------------

export interface AgentPolicySimulationRow {
  key: "command" | "tool" | "session" | "mcp";
  label: string;
  verdict: AgentPolicyPermission;
  detail: string;
  reasons: Array<{ code: string; detail: string }>;
}

/** Turn an evaluator response into ordered, explainable rows for the UI. */
export function simulationRows(response: AgentPolicySimulateResponse): AgentPolicySimulationRow[] {
  const rows: AgentPolicySimulationRow[] = [];

  if (response.command) {
    const decision = response.command;
    const capabilities = decision.capabilities.length > 0 ? decision.capabilities.join(", ") : "none";
    const classification =
      decision.classification === "known"
        ? "known"
        : decision.classification === "unknown_platform"
          ? "unknown platform"
          : "unclassified command";
    rows.push({
      key: "command",
      label: `Command${decision.command ? ` "${decision.command}"` : ""}`,
      verdict: decision.verdict,
      detail: `Capabilities: ${capabilities} · Classification: ${classification}`,
      reasons: decision.reasons,
    });
  }

  if (response.tool) {
    const decision = response.tool;
    rows.push({
      key: "tool",
      label: `Tool ${decision.tool ?? "(unknown)"}`,
      verdict: decision.verdict,
      detail: "",
      reasons: decision.reasons,
    });
  }

  if (response.session) {
    const decision = response.session;
    rows.push({
      key: "session",
      label: "Agent session",
      verdict: decision.verdict,
      detail: "One attached session, no broadcast.",
      reasons: decision.reasons,
    });
  }

  if (response.mcp) {
    const decision = response.mcp;
    rows.push({
      key: "mcp",
      label: "MCP access",
      verdict: decision.verdict,
      detail: "External MCP client request.",
      reasons: decision.reasons,
    });
  }

  return rows;
}

/** Short sentence describing a simulated target and command. */
export function describeSimulationRequest(request: AgentPolicySimulateRequest): string {
  const channel = request.target === "mcp" ? "MCP client" : "AI agent";
  const tool = request.tool ?? "run_command";
  const command = request.command ? ` running "${request.command}"` : "";
  return `${channel} · ${tool}${command}`;
}

/** Why a v1 file cannot be saved from the visual editor yet. */
export const AGENT_POLICY_MIGRATION_REQUIRED =
  "This policy uses schema version 1. Preview the migration and apply the preview before saving from the visual editor; the file has not been changed.";

// ---------------------------------------------------------------------------
// Saved device and inherited folder restrictions
// ---------------------------------------------------------------------------

/** The optional saved-device selector is mounted by the editor, not index.html. */
export const AGENT_POLICY_SIM_DEVICE_ID = "agent-policy-sim-device";
/** Standalone local-only mode checkbox, also mounted at bind time. */
export const AGENT_POLICY_SIM_STANDALONE_ID = "agent-policy-sim-standalone";
export const AGENT_POLICY_SIM_DEVICE_NOTE_ID = "agent-policy-sim-device-note";

function emptyScopeStatus(): ScopeStatusView {
  return { global: null, globalError: null, assignments: [], devices: [], folders: [] };
}

/**
 * Local policy keys the backend's `chain_for` would apply to a saved device:
 * each ancestor folder from outermost to innermost, then the device, keeping
 * only assignments that exist. Mirrors `normalize_folder_path` so a malformed
 * folder yields no ancestor keys.
 */
export function scopePolicyKeysForDevice(status: ScopeStatusView, deviceId: string): string[] {
  const device = status.devices.find((entry) => entry.id === deviceId);
  if (!device) return [];
  const assignments = new Set(status.assignments.map((entry) => entry.key));
  const keys: string[] = [];
  const folder = device.folder.trim();
  if (folder !== "") {
    const parts = folder.split("/").map((part) => part.trim());
    if (parts.every((part) => part !== "" && part !== "." && part !== "..")) {
      for (let depth = 1; depth <= parts.length; depth += 1) {
        const key = `folder:${parts.slice(0, depth).join("/")}`;
        if (assignments.has(key)) keys.push(key);
      }
    }
  }
  const deviceKey = `device:${device.id}`;
  if (assignments.has(deviceKey)) keys.push(deviceKey);
  return keys;
}

/** One-line description of the local layers a simulation includes. */
export function describeSimulatedScope(
  scope: NonNullable<AgentPolicySimulateResponse["scope"]>,
): string {
  if (scope.error) {
    return `Device/folder restrictions failed closed: ${scope.error}`;
  }
  const mode = scope.standalone
    ? "Standalone: only saved device and folder restrictions were evaluated; the draft policy was ignored"
    : "Draft policy plus saved device and inherited folder restrictions (strictest verdict wins)";
  const keys = scope.keys.length > 0 ? scope.keys.join(" → ") : "none";
  return `${mode}. Local layers applied (outermost first): ${keys}.`;
}

// ---------------------------------------------------------------------------
// DOM binding
// ---------------------------------------------------------------------------

/** Every element id the visual editor binds, in markup order. */
export const AGENT_POLICY_EDITOR_IDS = [
  "agent-policy-editor",
  "agent-policy-preset",
  "agent-policy-preset-note",
  "agent-policy-preset-apply",
  "agent-policy-state",
  "agent-policy-migrate",
  "agent-policy-migrate-text",
  "agent-policy-migrate-changes",
  "agent-policy-migrate-markdown",
  "agent-policy-migrate-preview",
  "agent-policy-migrate-apply",
  "agent-policy-autonomy",
  "agent-policy-tool-read-terminal",
  "agent-policy-tool-device-identity",
  "agent-policy-tool-run-command",
  "agent-policy-cap-diagnostics",
  "agent-policy-cap-configuration-read",
  "agent-policy-cap-configuration-write",
  "agent-policy-cap-filesystem-read",
  "agent-policy-cap-filesystem-write",
  "agent-policy-cap-service-control",
  "agent-policy-cap-destructive",
  "agent-policy-commands-default",
  "agent-policy-commands-allow",
  "agent-policy-commands-ask",
  "agent-policy-commands-deny",
  "agent-policy-sessions-require-attachment",
  "agent-policy-sessions-allow-broadcast",
  "agent-policy-sessions-max-targets",
  "agent-policy-approvals-scope",
  "agent-policy-approvals-timeout",
  "agent-policy-approvals-lifetime",
  "agent-policy-limits-commands-per-turn",
  "agent-policy-limits-commands-per-minute",
  "agent-policy-limits-max-output-bytes",
  "agent-policy-privacy-redact-secrets",
  "agent-policy-privacy-sensitive-output",
  "agent-policy-privacy-anonymize",
  "agent-policy-mcp-enabled",
  "agent-policy-mcp-shared-sessions-only",
  "agent-policy-connections-enabled",
  "agent-policy-connections-list-devices",
  "agent-policy-connections-open-session",
  "agent-policy-connections-close-session",
  "agent-policy-connections-reconnect-session",
  "agent-policy-connections-max-concurrent",
  "agent-policy-audit-enabled",
  "agent-policy-usage-tracking",
  "agent-policy-usage-max-cost-per-turn",
  "agent-policy-usage-max-cost-per-conversation",
  "agent-policy-usage-max-cost-per-day",
  "agent-policy-usage-max-cost-per-month",
  "agent-policy-usage-max-tokens-per-turn",
  "agent-policy-usage-max-requests-per-turn",
  "agent-policy-usage-warning-percent",
  "agent-policy-usage-warning-credit",
  "agent-policy-usage-on-unavailable",
  "agent-policy-markdown-preview",
  "agent-policy-reload",
  "agent-policy-discard",
  "agent-policy-save",
  "agent-policy-editor-status",
  "agent-policy-sim-command",
  "agent-policy-sim-platform",
  "agent-policy-sim-target",
  "agent-policy-sim-tool",
  "agent-policy-sim-shared",
  "agent-policy-sim-run",
  "agent-policy-sim-result",
] as const;

export interface AgentPolicyEditorDeps {
  readInstructions: () => Promise<AgentInstructions>;
  writeInstructions: (text: string) => Promise<AgentStatus>;
  presets: () => Promise<AgentPolicyPreset[]>;
  inspect: (text: string) => Promise<AgentPolicyInspect>;
  simulate: (request: AgentPolicySimulateRequest) => Promise<AgentPolicySimulateResponse>;
  migrationPreview: (text: string) => Promise<AgentPolicyMigrationPreview>;
  /**
   * Saved devices and local scope assignments for the optional device picker.
   * Defaults to `agentScopeStatus()` from desktop.ts so main.ts needs no change.
   */
  scopeStatus?: () => Promise<ScopeStatusView>;
  confirm: (message: string) => boolean;
  /** Called after a successful save so the raw instructions box can follow. */
  onSaved?: (text: string) => void;
}

export function bindAgentPolicyEditor(deps: AgentPolicyEditorDeps) {
  const get = <T extends HTMLElement = HTMLElement>(id: string): T => {
    const element = document.getElementById(id);
    if (!element) throw new Error(`The policy editor is missing the #${id} element.`);
    return element as unknown as T;
  };

  const root = get("agent-policy-editor");
  const presetSelect = get<HTMLSelectElement>("agent-policy-preset");
  const presetNote = get("agent-policy-preset-note");
  const presetApply = get<HTMLButtonElement>("agent-policy-preset-apply");
  const stateChip = get("agent-policy-state");
  const migrateBanner = get("agent-policy-migrate");
  const migrateText = get("agent-policy-migrate-text");
  const migrateChanges = get<HTMLUListElement>("agent-policy-migrate-changes");
  const migrateMarkdown = get("agent-policy-migrate-markdown");
  const migratePreviewButton = get<HTMLButtonElement>("agent-policy-migrate-preview");
  const migrateApplyButton = get<HTMLButtonElement>("agent-policy-migrate-apply");
  const autonomySelect = get<HTMLSelectElement>("agent-policy-autonomy");
  const commandsDefault = get<HTMLSelectElement>("agent-policy-commands-default");
  const commandsAllow = get<HTMLTextAreaElement>("agent-policy-commands-allow");
  const commandsAsk = get<HTMLTextAreaElement>("agent-policy-commands-ask");
  const commandsDeny = get<HTMLTextAreaElement>("agent-policy-commands-deny");
  const sessionsRequire = get<HTMLInputElement>("agent-policy-sessions-require-attachment");
  const sessionsBroadcast = get<HTMLInputElement>("agent-policy-sessions-allow-broadcast");
  const sessionsMaxTargets = get<HTMLInputElement>("agent-policy-sessions-max-targets");
  const approvalsScope = get<HTMLSelectElement>("agent-policy-approvals-scope");
  const approvalsTimeout = get<HTMLInputElement>("agent-policy-approvals-timeout");
  const approvalsLifetime = get<HTMLInputElement>("agent-policy-approvals-lifetime");
  const limitsTurn = get<HTMLInputElement>("agent-policy-limits-commands-per-turn");
  const limitsMinute = get<HTMLInputElement>("agent-policy-limits-commands-per-minute");
  const limitsOutput = get<HTMLInputElement>("agent-policy-limits-max-output-bytes");
  const privacyRedact = get<HTMLInputElement>("agent-policy-privacy-redact-secrets");
  const privacySensitive = get<HTMLSelectElement>("agent-policy-privacy-sensitive-output");
  const privacyAnonymize = get<HTMLInputElement>("agent-policy-privacy-anonymize");
  const mcpEnabled = get<HTMLInputElement>("agent-policy-mcp-enabled");
  const mcpShared = get<HTMLInputElement>("agent-policy-mcp-shared-sessions-only");
  const connectionsEnabled = get<HTMLInputElement>("agent-policy-connections-enabled");
  const connectionControls: Record<
    "listDevices" | "openSession" | "closeSession" | "reconnectSession",
    HTMLSelectElement
  > = {
    listDevices: get<HTMLSelectElement>("agent-policy-connections-list-devices"),
    openSession: get<HTMLSelectElement>("agent-policy-connections-open-session"),
    closeSession: get<HTMLSelectElement>("agent-policy-connections-close-session"),
    reconnectSession: get<HTMLSelectElement>("agent-policy-connections-reconnect-session"),
  };
  const connectionsMax = get<HTMLInputElement>("agent-policy-connections-max-concurrent");
  const auditEnabled = get<HTMLInputElement>("agent-policy-audit-enabled");
  const usageTracking = get<HTMLInputElement>("agent-policy-usage-tracking");
  const usageCostTurn = get<HTMLInputElement>("agent-policy-usage-max-cost-per-turn");
  const usageCostConversation = get<HTMLInputElement>("agent-policy-usage-max-cost-per-conversation");
  const usageCostDay = get<HTMLInputElement>("agent-policy-usage-max-cost-per-day");
  const usageCostMonth = get<HTMLInputElement>("agent-policy-usage-max-cost-per-month");
  const usageTokens = get<HTMLInputElement>("agent-policy-usage-max-tokens-per-turn");
  const usageRequests = get<HTMLInputElement>("agent-policy-usage-max-requests-per-turn");
  const usageWarningPercent = get<HTMLInputElement>("agent-policy-usage-warning-percent");
  const usageWarningCredit = get<HTMLInputElement>("agent-policy-usage-warning-credit");
  const usageUnavailable = get<HTMLSelectElement>("agent-policy-usage-on-unavailable");
  const preview = get("agent-policy-markdown-preview");
  const reloadButton = get<HTMLButtonElement>("agent-policy-reload");
  const discardButton = get<HTMLButtonElement>("agent-policy-discard");
  const saveButton = get<HTMLButtonElement>("agent-policy-save");
  const statusLine = get("agent-policy-editor-status");
  const simCommand = get<HTMLInputElement>("agent-policy-sim-command");
  const simPlatform = get<HTMLSelectElement>("agent-policy-sim-platform");
  const simTarget = get<HTMLSelectElement>("agent-policy-sim-target");
  const simTool = get<HTMLSelectElement>("agent-policy-sim-tool");
  const simShared = get<HTMLInputElement>("agent-policy-sim-shared");
  const simRun = get<HTMLButtonElement>("agent-policy-sim-run");
  const simResult = get("agent-policy-sim-result");

  const mountSimulatorScopeControls = () => {
    const query = (selector: string): Element | null => {
      if (typeof document.querySelector !== "function") return null;
      try {
        return document.querySelector(selector);
      } catch {
        return null;
      }
    };
    const existingDevice = document.getElementById(AGENT_POLICY_SIM_DEVICE_ID);
    const deviceSelect = existingDevice
      ? (existingDevice as HTMLSelectElement)
      : document.createElement("select");
    deviceSelect.id = AGENT_POLICY_SIM_DEVICE_ID;
    deviceSelect.className = "agent-policy-sim-device";
    if (!existingDevice) {
      const deviceField = document.createElement("label");
      deviceField.className = "settings-field";
      deviceField.textContent = "Saved device (optional)";
      deviceField.append(deviceSelect);
      const grid = query(".agent-policy-grid-sim");
      const card = query(".agent-policy-simulator");
      if (grid) grid.append(deviceField);
      else if (card) card.append(deviceField);
    }

    const standaloneCheck = document.createElement("input");
    standaloneCheck.type = "checkbox";
    standaloneCheck.id = AGENT_POLICY_SIM_STANDALONE_ID;
    standaloneCheck.checked = false;
    standaloneCheck.disabled = true;
    const standaloneField = document.createElement("label");
    standaloneField.className = "settings-check";
    standaloneField.textContent =
      "Standalone: evaluate the saved device restrictions only (ignore the draft policy)";
    standaloneField.append(standaloneCheck);

    const scopeNote = document.createElement("p");
    scopeNote.id = AGENT_POLICY_SIM_DEVICE_NOTE_ID;
    scopeNote.className = "settings-note agent-policy-sim-device-note";
    scopeNote.textContent =
      "Optional: choose a saved device to include its inherited folder and device restrictions in the simulation.";

    const inline = query(".agent-policy-simulator .inline-controls");
    if (inline && typeof inline.before === "function") {
      inline.before(standaloneField, scopeNote);
    } else {
      const card = query(".agent-policy-simulator");
      if (card) card.append(standaloneField, scopeNote);
    }
    return { deviceSelect, standaloneCheck, scopeNote };
  };
  const { deviceSelect, standaloneCheck, scopeNote } = mountSimulatorScopeControls();

  const toolControls: Record<"readTerminal" | "deviceIdentity" | "runCommand", HTMLSelectElement> = {
    readTerminal: get<HTMLSelectElement>("agent-policy-tool-read-terminal"),
    deviceIdentity: get<HTMLSelectElement>("agent-policy-tool-device-identity"),
    runCommand: get<HTMLSelectElement>("agent-policy-tool-run-command"),
  };
  const capabilityControls: Record<
    | "diagnostics"
    | "configurationRead"
    | "configurationWrite"
    | "filesystemRead"
    | "filesystemWrite"
    | "serviceControl"
    | "destructive",
    HTMLSelectElement
  > = {
    diagnostics: get<HTMLSelectElement>("agent-policy-cap-diagnostics"),
    configurationRead: get<HTMLSelectElement>("agent-policy-cap-configuration-read"),
    configurationWrite: get<HTMLSelectElement>("agent-policy-cap-configuration-write"),
    filesystemRead: get<HTMLSelectElement>("agent-policy-cap-filesystem-read"),
    filesystemWrite: get<HTMLSelectElement>("agent-policy-cap-filesystem-write"),
    serviceControl: get<HTMLSelectElement>("agent-policy-cap-service-control"),
    destructive: get<HTMLSelectElement>("agent-policy-cap-destructive"),
  };

  let presets: AgentPolicyPreset[] = [];
  let presetsLoaded = false;
  let state: AgentPolicyFormState | null = null;
  let body = "";
  /** The text the editor is currently in sync with: the file, or the starter preset. */
  let loadedText = "";
  let loadedVersion = 0;
  let fileMissing = false;
  let loadError: string | null = null;
  let migration: AgentPolicyMigrationPreview | null = null;
  let busy = false;
  /** Serialised form values the editor loaded, to tell edits from untouched state. */
  let loadedStateKey = "";
  /** Saved devices and local scope assignments for the optional device picker. */
  let scopeStatus: ScopeStatusView = emptyScopeStatus();
  let scopeError: string | null = null;

  function errorMessage(reason: unknown): string {
    return reason instanceof Error ? reason.message : String(reason);
  }

  function showStatus(text: string, isError = false): void {
    statusLine.textContent = text;
    statusLine.classList.toggle("form-error", isError);
  }

  function clearStatus(): void {
    showStatus("", false);
  }

  // ----- Saved device and inherited folder restrictions ------------------

  function updateScopeNote(): void {
    if (scopeError) {
      scopeNote.textContent = `Saved devices could not be loaded: ${scopeError} Draft-only simulation still works.`;
      scopeNote.classList.toggle("form-error", true);
      return;
    }
    scopeNote.classList.toggle("form-error", false);
    const deviceId = deviceSelect.value.trim();
    if (deviceId === "") {
      scopeNote.textContent =
        "Optional: choose a saved device to include its inherited folder and device restrictions in the simulation.";
      return;
    }
    const keys = scopePolicyKeysForDevice(scopeStatus, deviceId);
    const mode = standaloneCheck.checked
      ? "Standalone: only the saved device and folder restrictions are evaluated; the draft policy is ignored."
      : "Draft policy plus saved restrictions (strictest verdict wins).";
    scopeNote.textContent =
      keys.length === 0
        ? `${mode} No folder or device restrictions are saved for this device.`
        : `${mode} Applied in order: ${keys.join(" → ")}.`;
  }

  function renderDeviceOptions(): void {
    const previous = deviceSelect.value;
    const options: HTMLOptionElement[] = [];
    const none = document.createElement("option");
    none.value = "";
    none.textContent = "No saved device (draft policy only)";
    options.push(none);
    for (const device of scopeStatus.devices) {
      const option = document.createElement("option");
      option.value = device.id;
      option.textContent = device.folder ? `${device.folder} / ${device.name}` : device.name;
      options.push(option);
    }
    deviceSelect.replaceChildren(...options);
    deviceSelect.value = scopeStatus.devices.some((device) => device.id === previous)
      ? previous
      : "";
    standaloneCheck.disabled = deviceSelect.value === "";
    if (standaloneCheck.disabled) standaloneCheck.checked = false;
    updateScopeNote();
  }

  async function loadScopeStatus(): Promise<void> {
    try {
      scopeStatus = await (deps.scopeStatus ? deps.scopeStatus() : agentScopeStatus());
      scopeError = null;
    } catch (reason) {
      scopeStatus = emptyScopeStatus();
      scopeError = errorMessage(reason);
    }
    renderDeviceOptions();
  }

  deviceSelect.addEventListener("change", () => {
    standaloneCheck.disabled = deviceSelect.value === "";
    if (standaloneCheck.disabled) standaloneCheck.checked = false;
    updateScopeNote();
  });
  standaloneCheck.addEventListener("change", updateScopeNote);


  // ----- Presets --------------------------------------------------------

  function renderPresetOptions(): void {
    const options = presets.map((preset) => {
      const option = document.createElement("option");
      option.value = preset.id;
      option.textContent = preset.label;
      return option;
    });
    presetSelect.replaceChildren(...options);
    if (presets.some((preset) => preset.id === "custom")) presetSelect.value = "custom";
    else if (presets.length > 0) presetSelect.value = presets[0]!.id;
    updatePresetNote();
  }

  function selectedPreset(): AgentPolicyPreset | null {
    return presets.find((preset) => preset.id === presetSelect.value) ?? null;
  }

  function updatePresetNote(): void {
    const preset = selectedPreset();
    presetNote.textContent = preset ? preset.summary : "";
  }

  // ----- State <-> DOM --------------------------------------------------

  function readDomState(): AgentPolicyFormState {
    return {
      autonomy: autonomySelect.value as AgentPolicyAutonomy,
      tools: {
        readTerminal: toolControls.readTerminal.value as AgentPolicyPermission,
        deviceIdentity: toolControls.deviceIdentity.value as AgentPolicyPermission,
        runCommand: toolControls.runCommand.value as AgentPolicyPermission,
      },
      capabilities: {
        diagnostics: capabilityControls.diagnostics.value as AgentPolicyPermission,
        configurationRead: capabilityControls.configurationRead.value as AgentPolicyPermission,
        configurationWrite: capabilityControls.configurationWrite.value as AgentPolicyPermission,
        filesystemRead: capabilityControls.filesystemRead.value as AgentPolicyPermission,
        filesystemWrite: capabilityControls.filesystemWrite.value as AgentPolicyPermission,
        serviceControl: capabilityControls.serviceControl.value as AgentPolicyPermission,
        destructive: capabilityControls.destructive.value as AgentPolicyPermission,
      },
      commands: {
        default: commandsDefault.value as AgentPolicyPermission,
        allow: commandsAllow.value,
        ask: commandsAsk.value,
        deny: commandsDeny.value,
      },
      sessions: {
        requireAttachment: sessionsRequire.checked,
        allowBroadcast: sessionsBroadcast.checked,
        maxTargets: sessionsMaxTargets.value,
      },
      approvals: {
        defaultScope: approvalsScope.value as "once" | "session",
        timeoutSeconds: approvalsTimeout.value,
        maxLifetimeMinutes: approvalsLifetime.value,
      },
      limits: {
        commandsPerTurn: limitsTurn.value,
        commandsPerMinute: limitsMinute.value,
        maxOutputBytes: limitsOutput.value,
      },
      privacy: {
        redactSecrets: privacyRedact.checked,
        sensitiveOutput: privacySensitive.value as "allow" | "ask" | "redact",
        anonymize: privacyAnonymize.checked,
      },
      mcp: {
        enabled: mcpEnabled.checked,
        sharedSessionsOnly: mcpShared.checked,
      },
      connections: {
        enabled: connectionsEnabled.checked,
        listDevices: connectionControls.listDevices.value as AgentPolicyPermission,
        openSession: connectionControls.openSession.value as AgentPolicyPermission,
        closeSession: connectionControls.closeSession.value as AgentPolicyPermission,
        reconnectSession: connectionControls.reconnectSession.value as AgentPolicyPermission,
        maxConcurrentSessions: connectionsMax.value,
      },
      audit: {
        enabled: auditEnabled.checked,
      },
      usage: {
        tracking: usageTracking.checked,
        limits: {
          maxCostPerTurn: usageCostTurn.value,
          maxCostPerConversation: usageCostConversation.value,
          maxCostPerDay: usageCostDay.value,
          maxCostPerMonth: usageCostMonth.value,
          maxTokensPerTurn: usageTokens.value,
          maxRequestsPerTurn: usageRequests.value,
        },
        warnings: {
          remainingPercent: usageWarningPercent.value,
          remainingCredit: usageWarningCredit.value,
        },
        onUsageUnavailable: usageUnavailable.value as "ask" | "stop",
      },
    };
  }

  function renderState(): void {
    if (!state) return;
    autonomySelect.value = state.autonomy;
    (Object.keys(toolControls) as Array<keyof typeof toolControls>).forEach((key) => {
      toolControls[key].value = state!.tools[key];
    });
    (Object.keys(capabilityControls) as Array<keyof typeof capabilityControls>).forEach((key) => {
      capabilityControls[key].value = state!.capabilities[key];
    });
    commandsDefault.value = state.commands.default;
    commandsAllow.value = state.commands.allow;
    commandsAsk.value = state.commands.ask;
    commandsDeny.value = state.commands.deny;
    sessionsRequire.checked = state.sessions.requireAttachment;
    sessionsBroadcast.checked = state.sessions.allowBroadcast;
    sessionsMaxTargets.value = state.sessions.maxTargets;
    approvalsScope.value = state.approvals.defaultScope;
    approvalsTimeout.value = state.approvals.timeoutSeconds;
    approvalsLifetime.value = state.approvals.maxLifetimeMinutes;
    limitsTurn.value = state.limits.commandsPerTurn;
    limitsMinute.value = state.limits.commandsPerMinute;
    limitsOutput.value = state.limits.maxOutputBytes;
    privacyRedact.checked = state.privacy.redactSecrets;
    privacySensitive.value = state.privacy.sensitiveOutput;
    privacyAnonymize.checked = state.privacy.anonymize;
    mcpEnabled.checked = state.mcp.enabled;
    mcpShared.checked = state.mcp.sharedSessionsOnly;
    connectionsEnabled.checked = state.connections.enabled;
    (Object.keys(connectionControls) as Array<keyof typeof connectionControls>).forEach((key) => {
      connectionControls[key].value = state!.connections[key];
    });
    connectionsMax.value = state.connections.maxConcurrentSessions;
    auditEnabled.checked = state.audit.enabled;
    usageTracking.checked = state.usage.tracking;
    usageCostTurn.value = state.usage.limits.maxCostPerTurn;
    usageCostConversation.value = state.usage.limits.maxCostPerConversation;
    usageCostDay.value = state.usage.limits.maxCostPerDay;
    usageCostMonth.value = state.usage.limits.maxCostPerMonth;
    usageTokens.value = state.usage.limits.maxTokensPerTurn;
    usageRequests.value = state.usage.limits.maxRequestsPerTurn;
    usageWarningPercent.value = state.usage.warnings.remainingPercent;
    usageWarningCredit.value = state.usage.warnings.remainingCredit;
    usageUnavailable.value = state.usage.onUsageUnavailable;
  }

  // ----- Derived state --------------------------------------------------

  function builtDraft(): AgentPolicyBuildResult | null {
    return state ? buildAgentPolicyMarkdown(state, body) : null;
  }

  function isDirtyNow(): boolean {
    if (!state) return false;
    if (JSON.stringify(state) !== loadedStateKey) return true;
    // A version 1 file is represented by its effective settings; it only
    // becomes dirty when a visual value changes or a preview is applied.
    if (loadedVersion === 1) return false;
    const built = builtDraft();
    if (!built) return false;
    if (!built.ok) return true;
    return built.markdown !== loadedText;
  }

  function updateDirty(): void {
    if (loadError !== null || state === null) {
      stateChip.textContent = loadError !== null ? "Not loaded" : "";
      return;
    }
    if (fileMissing && !isDirtyNow()) {
      stateChip.textContent = "New file — not saved yet";
      return;
    }
    stateChip.textContent = isDirtyNow() ? "Unsaved changes" : "In sync with agent.md";
  }

  function updatePreview(): void {
    const built = builtDraft();
    if (!built) {
      preview.textContent = "";
      return;
    }
    preview.textContent = built.ok
      ? built.markdown
      : built.errors.map((error) => `• ${error}`).join("\n");
  }

  function setFormDisabled(disabled: boolean): void {
    autonomySelect.disabled = disabled;
    (Object.keys(toolControls) as Array<keyof typeof toolControls>).forEach((key) => {
      toolControls[key].disabled = disabled;
    });
    (Object.keys(capabilityControls) as Array<keyof typeof capabilityControls>).forEach((key) => {
      capabilityControls[key].disabled = disabled;
    });
    commandsDefault.disabled = disabled;
    commandsAllow.disabled = disabled;
    commandsAsk.disabled = disabled;
    commandsDeny.disabled = disabled;
    sessionsRequire.disabled = disabled;
    sessionsBroadcast.disabled = disabled;
    sessionsMaxTargets.disabled = disabled;
    approvalsScope.disabled = disabled;
    approvalsTimeout.disabled = disabled;
    approvalsLifetime.disabled = disabled;
    limitsTurn.disabled = disabled;
    limitsMinute.disabled = disabled;
    limitsOutput.disabled = disabled;
    privacyRedact.disabled = disabled;
    privacySensitive.disabled = disabled;
    privacyAnonymize.disabled = disabled;
    mcpEnabled.disabled = disabled;
    mcpShared.disabled = disabled;
    connectionsEnabled.disabled = disabled;
    (Object.keys(connectionControls) as Array<keyof typeof connectionControls>).forEach((key) => {
      connectionControls[key].disabled = disabled;
    });
    connectionsMax.disabled = disabled;
    auditEnabled.disabled = disabled;
    usageTracking.disabled = disabled;
    usageCostTurn.disabled = disabled;
    usageCostConversation.disabled = disabled;
    usageCostDay.disabled = disabled;
    usageCostMonth.disabled = disabled;
    usageTokens.disabled = disabled;
    usageRequests.disabled = disabled;
    usageWarningPercent.disabled = disabled;
    usageWarningCredit.disabled = disabled;
    usageUnavailable.disabled = disabled;
  }

  function syncButtons(): void {
    const unavailable = busy || loadError !== null || state === null;
    presetApply.disabled = unavailable || presets.length === 0;
    reloadButton.disabled = busy;
    discardButton.disabled = unavailable || !isDirtyNow();
    // Version 1 files must go through the migration preview first.
    saveButton.disabled = unavailable || loadedVersion === 1;
    simRun.disabled = unavailable;
    migratePreviewButton.disabled = busy || loadedVersion !== 1;
    migrateApplyButton.disabled =
      busy || !(migration?.applicable === true && typeof migration.markdown === "string");
  }

  function refreshDerived(): void {
    updateDirty();
    updatePreview();
    syncButtons();
  }

  // ----- Migration banner ----------------------------------------------

  function renderMigration(): void {
    const visible = loadedVersion === 1 || migration !== null;
    migrateBanner.hidden = !visible;
    if (!visible) {
      migrateChanges.replaceChildren();
      migrateMarkdown.hidden = true;
      migrateMarkdown.textContent = "";
      return;
    }

    if (!migration) {
      migrateText.textContent =
        "This file uses schema version 1. Preview the version 2 migration here. Nothing changes until you apply the preview to the editor and save the policy.";
      migrateChanges.replaceChildren();
      migrateMarkdown.hidden = true;
      migrateMarkdown.textContent = "";
      return;
    }

    if (migration.error) {
      migrateText.textContent = `Migration preview failed: ${migration.error}`;
    } else if (migration.applicable) {
      migrateText.textContent =
        "Version 1 → 2 migration preview. Nothing has changed: review the differences, then use the preview and save if you agree.";
    } else {
      migrateText.textContent = migration.changes[0] ?? "This file does not need a migration.";
    }

    const items = migration.changes.map((line) => {
      const item = document.createElement("li");
      item.textContent = line;
      return item;
    });
    migrateChanges.replaceChildren(...items);

    const markdown = migration.applicable && migration.markdown ? migration.markdown : "";
    migrateMarkdown.hidden = markdown === "";
    migrateMarkdown.textContent = markdown;
  }

  // ----- Loading --------------------------------------------------------

  function adoptInspected(
    inspected: AgentPolicyInspect,
    text: string,
    options: { missing: boolean },
  ): boolean {
    if (!inspected.ok || !inspected.report) {
      loadError = inspected.error ?? "The policy could not be parsed.";
      state = null;
      body = "";
      migration = null;
      setFormDisabled(true);
      renderMigration();
      refreshDerived();
      return false;
    }
    loadError = null;
    state = stateFromReport(inspected.report);
    body = inspected.body;
    loadedText = text;
    loadedVersion = inspected.report.version;
    fileMissing = options.missing;
    migration = null;
    loadedStateKey = JSON.stringify(state);
    setFormDisabled(false);
    renderState();
    renderMigration();
    refreshDerived();
    return true;
  }

  async function loadPresets(): Promise<void> {
    if (presetsLoaded) return;
    presets = await deps.presets();
    presetsLoaded = true;
    renderPresetOptions();
  }

  async function refresh(): Promise<void> {
    if (busy) return;
    busy = true;
    syncButtons();
    try {
      await loadPresets();
      await loadScopeStatus();
      const instructions = await deps.readInstructions();
      if (!instructions.exists) {
        const starter = presets.find((preset) => preset.id === "custom") ?? presets[presets.length - 1];
        if (!starter) {
          showStatus("No policy presets are available to start from.", true);
          return;
        }
        const inspected = await deps.inspect(starter.markdown);
        if (!adoptInspected(inspected, starter.markdown, { missing: true })) {
          showStatus(`The starter policy could not be parsed: ${loadError ?? "unknown error"}`, true);
          return;
        }
        showStatus("No agent.md yet. Review the policy and save it to create the file.", false);
        return;
      }
      const inspected = await deps.inspect(instructions.text);
      if (!adoptInspected(inspected, instructions.text, { missing: false })) {
        showStatus(
          `The visual editor cannot read this file yet: ${loadError ?? "unknown error"} Fix it in the raw Instructions file box above, then choose Reload.`,
          true,
        );
        return;
      }
      clearStatus();
    } catch (reason) {
      showStatus(errorMessage(reason), true);
    } finally {
      busy = false;
      syncButtons();
      updatePreview();
      updateDirty();
    }
  }

  // ----- Events: editing ------------------------------------------------

  function onEdit(): void {
    if (!state || loadError !== null) return;
    state = readDomState();
    refreshDerived();
    clearStatus();
  }

  root.addEventListener("input", onEdit);
  root.addEventListener("change", onEdit);

  presetSelect.addEventListener("change", () => {
    updatePresetNote();
  });

  // ----- Presets --------------------------------------------------------

  presetApply.addEventListener("click", async () => {
    if (busy || !state) return;
    const preset = selectedPreset();
    if (!preset) return;
    if (
      isDirtyNow() &&
      !deps.confirm(
        `Replace the unsaved visual edits with the ${preset.label} preset? The Markdown instructions stay unchanged.`,
      )
    ) {
      return;
    }
    busy = true;
    syncButtons();
    try {
      const inspected = await deps.inspect(preset.markdown);
      if (!inspected.ok || !inspected.report) {
        showStatus(
          `The ${preset.label} preset could not be parsed: ${inspected.error ?? "unknown error"}`,
          true,
        );
        return;
      }
      state = stateFromReport(inspected.report);
      if (body.trim() === "") body = inspected.body;
      // Keep the current Markdown body; only the settings block changes.
      setFormDisabled(false);
      renderState();
      renderMigration();
      refreshDerived();
      showStatus(
        `Applied the ${preset.label} preset to the editor. Nothing is saved until you save the policy.`,
        false,
      );
    } catch (reason) {
      showStatus(errorMessage(reason), true);
    } finally {
      busy = false;
      syncButtons();
    }
  });

  // ----- Migration preview ----------------------------------------------

  migratePreviewButton.addEventListener("click", async () => {
    if (busy || loadedVersion !== 1) return;
    busy = true;
    syncButtons();
    try {
      migration = await deps.migrationPreview(loadedText);
      renderMigration();
      clearStatus();
    } catch (reason) {
      showStatus(errorMessage(reason), true);
    } finally {
      busy = false;
      syncButtons();
    }
  });

  migrateApplyButton.addEventListener("click", async () => {
    if (busy || !migration?.applicable || !migration.markdown) return;
    if (
      isDirtyNow() &&
      !deps.confirm(
        "Replace the unsaved visual edits with the migration preview? agent.md is not written until you save the policy.",
      )
    ) {
      return;
    }
    const migratedMarkdown = migration.markdown;
    busy = true;
    syncButtons();
    try {
      const inspected = await deps.inspect(migratedMarkdown);
      if (!inspected.ok || !inspected.report) {
        showStatus(
          `The migration preview could not be read back: ${inspected.error ?? "unknown error"}`,
          true,
        );
        return;
      }
      state = stateFromReport(inspected.report);
      body = inspected.body;
      loadedVersion = inspected.report.version;
      loadedStateKey = JSON.stringify(state);
      migration = null;
      fileMissing = false;
      setFormDisabled(false);
      renderState();
      renderMigration();
      refreshDerived();
      showStatus(
        "Migration preview loaded into the editor. Review it, then save the policy to write agent.md.",
        false,
      );
    } catch (reason) {
      showStatus(errorMessage(reason), true);
    } finally {
      busy = false;
      syncButtons();
    }
  });

  // ----- Reload and discard --------------------------------------------

  reloadButton.addEventListener("click", async () => {
    if (busy) return;
    if (
      isDirtyNow() &&
      !deps.confirm("Discard the unsaved visual changes and reload agent.md?")
    ) {
      return;
    }
    await refresh();
    if (loadError === null) {
      showStatus(
        fileMissing ? "Reloaded. No agent.md exists yet." : "Reloaded agent.md.",
        false,
      );
    }
  });

  discardButton.addEventListener("click", async () => {
    if (busy || !state) return;
    if (!isDirtyNow()) return;
    if (!deps.confirm("Discard the unsaved visual changes?")) return;
    try {
      const inspected = await deps.inspect(loadedText);
      if (adoptInspected(inspected, loadedText, { missing: fileMissing })) {
        showStatus("Visual changes discarded.", false);
      } else {
        showStatus(`Could not restore the loaded policy: ${loadError ?? "unknown error"}`, true);
      }
    } catch (reason) {
      showStatus(errorMessage(reason), true);
    }
  });

  // ----- Save (consent required) ---------------------------------------

  saveButton.addEventListener("click", async () => {
    if (busy || !state || loadError !== null) return;
    if (loadedVersion === 1) {
      showStatus(AGENT_POLICY_MIGRATION_REQUIRED, true);
      return;
    }
    const built = buildAgentPolicyMarkdown(state, body);
    if (!built.ok) {
      showStatus(`Fix these problems before saving: ${built.errors.join(" ")}`, true);
      return;
    }
    const message = [
      fileMissing ? "Create agent.md with this policy?" : "Save this policy to agent.md?",
      "The AI agent will use it for its next call.",
      "The Markdown instructions after the closing delimiter are kept as written. Any unsaved edits in the raw Instructions file box above will be replaced.",
    ].join("\n\n");
    if (!deps.confirm(message)) {
      showStatus("Save cancelled. Nothing was written.", false);
      return;
    }
    busy = true;
    syncButtons();
    try {
      await deps.writeInstructions(built.markdown);
      loadedText = built.markdown;
      loadedStateKey = JSON.stringify(state);
      fileMissing = false;
      loadedVersion = 2;
      migration = null;
      renderMigration();
      refreshDerived();
      deps.onSaved?.(built.markdown);
      showStatus("Policy saved to agent.md.", false);
    } catch (reason) {
      showStatus(errorMessage(reason), true);
    } finally {
      busy = false;
      syncButtons();
    }
  });

  // ----- Simulator ------------------------------------------------------

  function draftForSimulation(): string | null {
    // A version 1 file stays exactly as it is on disk until the operator
    // applies the migration preview, so simulate the file itself.
    if (loadedVersion === 1) return loadedText;
    const built = builtDraft();
    if (!built) return null;
    if (!built.ok) {
      showStatus(`Fix these problems before simulating: ${built.errors.join(" ")}`, true);
      return null;
    }
    return built.markdown;
  }

  function renderSimulation(response: AgentPolicySimulateResponse): void {
    simResult.replaceChildren();
    if (!response.ok) {
      const error = document.createElement("p");
      error.className = "agent-policy-sim-error form-error";
      error.textContent = `Policy error: ${response.policyError ?? "the draft did not parse"}`;
      simResult.append(error);
      return;
    }
    const effective = response.effective;
    const headline = document.createElement("p");
    if (effective) {
      headline.className = `agent-policy-sim-effective agent-policy-verdict verdict-${effective}`;
      headline.textContent = `Overall result: ${agentPolicyVerdictLabel(effective)}`;
    } else {
      headline.className = "agent-policy-sim-effective";
      headline.textContent = "Overall result: no checks were evaluated";
    }
    simResult.append(headline);

    if (response.scope) {
      const scopeInfo = document.createElement("p");
      scopeInfo.className = "agent-policy-sim-scope settings-note";
      if (response.scope.error) scopeInfo.classList.toggle("form-error", true);
      scopeInfo.textContent = describeSimulatedScope(response.scope);
      simResult.append(scopeInfo);
    }

    for (const row of simulationRows(response)) {
      const block = document.createElement("div");
      block.className = "agent-policy-sim-row";
      const title = document.createElement("p");
      title.className = `agent-policy-sim-row-title agent-policy-verdict verdict-${row.verdict}`;
      title.textContent = `${row.label}: ${agentPolicyVerdictLabel(row.verdict)}`;
      block.append(title);
      if (row.detail) {
        const detail = document.createElement("p");
        detail.className = "agent-policy-sim-detail";
        detail.textContent = row.detail;
        block.append(detail);
      }
      if (row.reasons.length > 0) {
        const list = document.createElement("ul");
        list.className = "agent-policy-sim-reasons";
        for (const reason of row.reasons) {
          const item = document.createElement("li");
          item.textContent = `${reason.code}: ${reason.detail}`;
          list.append(item);
        }
        block.append(list);
      }
      simResult.append(block);
    }
  }

  simRun.addEventListener("click", async () => {
    if (busy || !state) return;
    const standalone = standaloneCheck.checked;
    const device = deviceSelect.value.trim();
    if (standalone && device === "") {
      showStatus(
        "Choose a saved device to evaluate its local restrictions in standalone mode.",
        true,
      );
      return;
    }
    let text: string;
    if (standalone) {
      // Standalone mode evaluates only the saved device's local restrictions;
      // the draft policy is ignored, so an incomplete draft cannot block it.
      text = loadedText;
    } else {
      const draft = draftForSimulation();
      if (draft === null) return;
      text = draft;
    }
    const command = simCommand.value.trim();
    const platformValue = simPlatform.value;
    const request: AgentPolicySimulateRequest = {
      text,
      target: simTarget.value as AgentPolicySimulatorChannel,
      command: command === "" ? null : command,
      platform: platformValue === "" ? null : (platformValue as AgentPolicySimulateRequest["platform"]),
      tool: (simTool.value as AgentPolicySimulatorTool) || null,
      sharedSession: simShared.checked,
      device: device === "" ? null : device,
      standalone,
    };
    busy = true;
    syncButtons();
    try {
      const response = await deps.simulate(request);
      renderSimulation(response);
    } catch (reason) {
      simResult.replaceChildren();
      const error = document.createElement("p");
      error.className = "agent-policy-sim-error form-error";
      error.textContent = `Simulation failed: ${errorMessage(reason)}`;
      simResult.append(error);
    } finally {
      busy = false;
      syncButtons();
    }
  });

  // Initial paint: nothing is loaded until refresh().
  renderMigration();
  renderDeviceOptions();
  updatePresetNote();
  syncButtons();

  return { refresh, isDirty: isDirtyNow, deviceSelect, standaloneCheck, scopeNote };
}
