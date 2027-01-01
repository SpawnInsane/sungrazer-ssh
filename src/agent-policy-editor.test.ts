import { describe, expect, it } from "vitest";
import indexHtml from "../index.html?raw";
import {
  AGENT_POLICY_EDITOR_IDS,
  AGENT_POLICY_MIGRATION_REQUIRED,
  AGENT_POLICY_SIM_DEVICE_ID,
  AGENT_POLICY_SIM_DEVICE_NOTE_ID,
  AGENT_POLICY_SIM_STANDALONE_ID,
  applyAgentPolicyPreset,
  bindAgentPolicyEditor,
  buildAgentPolicyMarkdown,
  describeSimulatedScope,
  describeSimulationRequest,
  policyPatternList,
  quoteAgentPolicyPattern,
  scopePolicyKeysForDevice,
  simulationRows,
  splitAgentDocument,
  stateFromReport,
  type AgentPolicyEditorDeps,
} from "./agent-policy-editor";
import type {
  AgentInstructions,
  AgentPolicyInspect,
  AgentPolicyMigrationPreview,
  AgentPolicyPreset,
  AgentPolicyReport,
  AgentPolicySimulateRequest,
  AgentPolicySimulateResponse,
  AgentStatus,
  ScopeStatusView,
} from "./desktop";

const NOTES_BODY = "# Notes\n\nKeep this markdown exactly: --- markers, `code`, and trailing spaces.  \n";

function sampleReport(overrides: Partial<AgentPolicyReport> = {}): AgentPolicyReport {
  return {
    version: 2,
    autonomy: "confirm",
    tools: { readTerminal: "allow", deviceIdentity: "allow", runCommand: "allow" },
    capabilities: {
      diagnostics: "allow",
      configurationRead: "allow",
      configurationWrite: "ask",
      filesystemRead: "allow",
      filesystemWrite: "ask",
      serviceControl: "ask",
      destructive: "deny",
    },
    commands: {
      default: "deny",
      allow: ["show *", "display *"],
      ask: ["set *"],
      deny: ["commit *", "reboot"],
    },
    sessions: { requireAttachment: true, allowBroadcast: false, maxTargets: 1 },
    approvals: { defaultScope: "once", timeoutSeconds: 120, maxLifetimeMinutes: 30, shareBetweenAgents: false },
    limits: { commandsPerTurn: 20, commandsPerMinute: 30, maxOutputBytes: 16384 },
    privacy: { redactSecrets: true, sensitiveOutput: "redact", anonymize: true },
    mcp: { enabled: true, sharedSessionsOnly: true },
    audit: { enabled: true, recordOutput: false },
    usage: {
      tracking: true,
      limits: {
        maxCostPerTurn: 0.5,
        maxCostPerConversation: 5,
        maxCostPerDay: 10,
        maxCostPerMonth: 100,
        maxTokensPerTurn: 20000,
        maxRequestsPerTurn: 20,
      },
      warnings: { remainingPercent: 20, remainingCredit: 5 },
      onBudgetExceeded: "stop",
      onUsageUnavailable: "stop",
    },
    ...overrides,
  };
}

function reportMarkdown(report: AgentPolicyReport = sampleReport(), body = NOTES_BODY): string {
  const built = buildAgentPolicyMarkdown(stateFromReport(report), body);
  if (!built.ok) throw new Error(built.errors.join("; "));
  return built.markdown;
}

function samplePresets(): AgentPolicyPreset[] {
  return [
    {
      id: "observer",
      label: "Observer",
      summary: "Read-only monitoring.",
      markdown: reportMarkdown(sampleReport({ autonomy: "read-only" }), "# Observer instructions\n"),
    },
    {
      id: "diagnostics",
      label: "Diagnostics",
      summary: "Troubleshooting with approvals.",
      markdown: reportMarkdown(sampleReport(), "# Diagnostics instructions\n"),
    },
    {
      id: "custom",
      label: "Custom",
      summary: "Conservative starting point.",
      markdown: reportMarkdown(sampleReport(), "# Custom instructions\n"),
    },
  ];
}

function sampleDecision(verdict: "allow" | "ask" | "deny", overrides: Partial<NonNullable<AgentPolicySimulateResponse["command"]>> = {}) {
  return {
    verdict,
    reasons: [{ code: `command_${verdict}`, detail: `Decision is ${verdict}.` }],
    capabilities: ["diagnostics"],
    classification: "known" as const,
    platform: "show-cli" as const,
    tool: "run_command",
    command: "show version",
    ...overrides,
  };
}

function sampleSimulation(overrides: Partial<AgentPolicySimulateResponse> = {}): AgentPolicySimulateResponse {
  return {
    ok: true,
    policyError: null,
    version: 2,
    channel: "agent",
    platform: "show-cli",
    command: sampleDecision("allow"),
    tool: sampleDecision("allow", { reasons: [{ code: "tool_allowed", detail: "run_command is set to allow." }] }),
    session: sampleDecision("allow", {
      reasons: [{ code: "session_ok", detail: "1 target(s) satisfy the session policy." }],
      capabilities: [],
      tool: null,
      command: null,
    }),
    mcp: null,
    effective: "allow",
    ...overrides,
  };
}

function sampleScopeStatus(overrides: Partial<ScopeStatusView> = {}): ScopeStatusView {
  const deviceId = "a0e9c4e0-0000-4000-8000-000000000001";
  const deviceKey = `device:${deviceId}`;
  return {
    global: null,
    globalError: null,
    devices: [{ id: deviceId, name: "Edge", folder: "Lab/Branch" }],
    folders: ["Lab", "Lab/Branch"],
    assignments: [
      { key: "folder:Lab", kind: "folder", policy: "---\nversion: 2\n---\n", report: null, error: null },
      { key: "folder:Lab/Branch", kind: "folder", policy: "---\nversion: 2\n---\n", report: null, error: null },
      { key: deviceKey, kind: "device", policy: "---\nversion: 2\n---\n", report: null, error: null },
    ],
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// Markup contract
// ---------------------------------------------------------------------------

describe("policy editor markup contract", () => {
  it("keeps every policy editor element id present and unique in index.html", () => {
    const ids = [...indexHtml.matchAll(/\bid=["']([^"']+)["']/g)].map((match) => match[1]);
    for (const id of AGENT_POLICY_EDITOR_IDS) {
      expect(ids.filter((candidate) => candidate === id), id).toHaveLength(1);
    }
  });

  it("places the policy editor inside the AI Agent pane", () => {
    const pane = /<section[^>]*data-settings-pane="agent"[^>]*>[\s\S]*?<\/section>\s*<section[^>]*data-settings-pane="mcp"/.exec(indexHtml);
    expect(pane).not.toBeNull();
    expect(pane![0]).toContain('id="agent-policy-editor"');
    expect(pane![0]).toContain('id="agent-policy-sim-command"');
    expect(pane![0]).toContain('id="agent-policy-migrate"');
  });

  it("defaults the connections permission controls to deny before a policy loads", () => {
    for (const id of [
      "agent-policy-connections-list-devices",
      "agent-policy-connections-open-session",
      "agent-policy-connections-close-session",
      "agent-policy-connections-reconnect-session",
    ]) {
      const select = new RegExp(`<select id="${id}">([\\s\\S]*?)</select>`).exec(indexHtml);
      expect(select, id).not.toBeNull();
      expect(select![1], id).toContain('<option value="deny" selected>Deny</option>');
    }
    expect(indexHtml).toMatch(/id="agent-policy-connections-max-concurrent"[^>]*value="1"/);
  });

  it("offers the six shipped presets and both simulator targets in the markup hints", () => {
    expect(indexHtml).toContain("Apply preset to editor");
    expect(indexHtml).toContain("Preview migration");
    expect(indexHtml).toContain("Use preview in editor");
    expect(indexHtml).toContain('<option value="agent">AI agent (in-app)</option>');
    expect(indexHtml).toContain('<option value="mcp">MCP client</option>');
    expect(indexHtml).toContain("Nothing is executed, sent to a device, or saved.");
    // The editor never offers an automatic save or a destructive command runner.
    expect(indexHtml).not.toContain("agent-policy-auto-save");
  });
});

// ---------------------------------------------------------------------------
// Pure helpers
// ---------------------------------------------------------------------------

describe("agent.md document helpers", () => {
  it("splits frontmatter and keeps the body byte for byte", () => {
    const text = `---\nversion: 2\n---\n${NOTES_BODY}`;
    const parts = splitAgentDocument(text);
    expect(parts.frontmatter).toBe("version: 2\n");
    expect(parts.body).toBe(NOTES_BODY);
  });

  it("keeps CRLF bodies and empty bodies intact", () => {
    expect(splitAgentDocument("---\r\nversion: 2\r\n---\r\nBody  \r\n").body).toBe("Body  \r\n");
    expect(splitAgentDocument("---\nversion: 2\n---\n").body).toBe("");
    expect(splitAgentDocument("---\nversion: 2\n---").body).toBe("");
    expect(splitAgentDocument("---\nversion: 2\n---\n\n# Heading\n").body).toBe("\n# Heading\n");
  });

  it("reports a missing or unclosed frontmatter as no frontmatter", () => {
    expect(splitAgentDocument("Body only\n")).toEqual({ frontmatter: null, body: "" });
    expect(splitAgentDocument("---\nversion: 2\nBody\n")).toEqual({ frontmatter: null, body: "" });
    expect(splitAgentDocument("")).toEqual({ frontmatter: null, body: "" });
  });

  it("applies a preset frontmatter while preserving the current markdown body", () => {
    const current = `---\nversion: 2\nautonomy: auto\n---\n${NOTES_BODY}`;
    const preset = `---\nversion: 2\nautonomy: read-only\n---\nPreset body\n`;
    const applied = applyAgentPolicyPreset(preset, current);
    expect(applied).toBe(`---\nversion: 2\nautonomy: read-only\n---\n${NOTES_BODY}`);
  });

  it("uses the preset body when the current body is empty", () => {
    const preset = `---\nversion: 2\nautonomy: read-only\n---\nPreset body\n`;
    expect(applyAgentPolicyPreset(preset, "---\nversion: 2\n---\n")).toBe(preset);
    expect(applyAgentPolicyPreset(preset, "---\nversion: 2\n---\n \n")).toBe(preset);
  });

  it("quotes patterns with the strict parser's rules", () => {
    expect(quoteAgentPolicyPattern("show *")).toBe('"show *"');
    expect(quoteAgentPolicyPattern("show 'quoted' *")).toBe('"show \'quoted\' *"');
    expect(quoteAgentPolicyPattern('say "hi"')).toBe("'say \"hi\"'");
    expect(quoteAgentPolicyPattern('both \' and " here')).toBe('both \' and " here');
    expect(quoteAgentPolicyPattern('both \' and " # here')).toBeNull();
    expect(quoteAgentPolicyPattern('#both \' and " here')).toBeNull();
  });

  it("splits pattern textareas into trimmed non-empty lines and validates limits", () => {
    const errors: string[] = [];
    expect(policyPatternList("show *\n\n  set *  \n", "allow", errors)).toEqual(["show *", "set *"]);
    expect(errors).toEqual([]);

    const longErrors: string[] = [];
    policyPatternList(`${"a".repeat(201)}\nshow\tversion`, "allow", longErrors);
    expect(longErrors).toHaveLength(2);
    expect(longErrors[0]).toContain("longer than 200");
    expect(longErrors[1]).toContain("control characters");

    const manyErrors: string[] = [];
    policyPatternList(Array.from({ length: 201 }, () => "show *").join("\n"), "deny", manyErrors);
    expect(manyErrors[0]).toContain("more than 200");
  });
});

describe("policy form serialisation", () => {
  it("renders the complete canonical version 2 settings block and appends the body verbatim", () => {
    const built = buildAgentPolicyMarkdown(stateFromReport(sampleReport()), NOTES_BODY);
    expect(built.ok).toBe(true);
    if (!built.ok) return;
    expect(built.markdown).toContain("---\nversion: 2\nautonomy: confirm\ntools:\n  read_terminal: allow\n");
    expect(built.markdown).toContain("commands:\n  default: deny\n  allow:\n    - \"show *\"\n    - \"display *\"\n  ask:\n    - \"set *\"\n");
    expect(built.markdown).toContain("  share_between_agents: false\n");
    expect(built.markdown).toContain("  record_output: false\n");
    expect(built.markdown).toContain("  limits:\n    max_cost_per_turn: 0.5\n    max_cost_per_conversation: 5\n");
    expect(built.markdown).toContain("    remaining_credit: 5\n");
    expect(built.markdown.endsWith(`---\n${NOTES_BODY}`)).toBe(true);
    // The generated document is parseable shape: a single frontmatter block.
    expect(splitAgentDocument(built.markdown).body).toBe(NOTES_BODY);
  });

  it("keeps an empty body empty and omits blank optional budgets", () => {
    const state = stateFromReport(
      sampleReport({
        commands: { default: "ask", allow: [], ask: [], deny: [] },
        usage: {
          tracking: false,
          limits: {
            maxCostPerTurn: null,
            maxCostPerConversation: null,
            maxCostPerDay: null,
            maxCostPerMonth: null,
            maxTokensPerTurn: null,
            maxRequestsPerTurn: null,
          },
          warnings: { remainingPercent: null, remainingCredit: null },
          onBudgetExceeded: "stop",
          onUsageUnavailable: "ask",
        },
      }),
    );
    const built = buildAgentPolicyMarkdown(state, "");
    expect(built.ok).toBe(true);
    if (!built.ok) return;
    expect(built.markdown).toContain("  allow: []\n  ask: []\n  deny: []\n");
    expect(built.markdown).toContain("usage:\n  tracking: false\n  limits:\n  warnings:\n  on_budget_exceeded: stop\n  on_usage_unavailable: ask\n---\n");
    expect(built.markdown.endsWith("---\n")).toBe(true);
    expect(built.markdown).not.toContain("max_cost");
  });

  it("rejects out-of-range numbers and malformed amounts with field names", () => {
    const state = stateFromReport(sampleReport());
    state.sessions.maxTargets = "0";
    state.approvals.timeoutSeconds = "601";
    state.approvals.maxLifetimeMinutes = "1.5";
    state.limits.commandsPerTurn = "501";
    state.limits.commandsPerMinute = "0";
    state.limits.maxOutputBytes = "255";
    state.usage.limits.maxCostPerDay = "-5";
    state.usage.limits.maxCostPerMonth = "1e3";
    state.usage.limits.maxTokensPerTurn = "10000001";
    state.usage.limits.maxRequestsPerTurn = "0";
    state.usage.warnings.remainingPercent = "101";
    state.usage.warnings.remainingCredit = "5.";
    const built = buildAgentPolicyMarkdown(state, "");
    expect(built.ok).toBe(false);
    if (built.ok) return;
    for (const needle of [
      "Maximum targets",
      "Approval timeout (seconds)",
      "Approval lifetime (minutes)",
      "Commands per turn",
      "Commands per minute",
      "Maximum output bytes",
      "Cost limit per day",
      "Cost limit per month",
      "Token limit per turn",
      "Request limit per turn",
      "Low-remaining warning (%)",
      "Low-credit warning",
    ]) {
      expect(built.errors.some((error) => error.includes(needle)), needle).toBe(true);
    }
  });

  it("rejects a pattern that cannot be quoted", () => {
    const state = stateFromReport(sampleReport());
    state.commands.deny = "both ' and \" # here";
    const built = buildAgentPolicyMarkdown(state, "");
    expect(built.ok).toBe(false);
    if (built.ok) return;
    expect(built.errors[0]).toContain("cannot be written");
  });

  it("rejects a bare pattern starting with # that mixes quotes", () => {
    const state = stateFromReport(sampleReport());
    state.commands.deny = "#both ' and \" here";
    const built = buildAgentPolicyMarkdown(state, "");
    expect(built.ok).toBe(false);
    if (built.ok) return;
    expect(built.errors[0]).toContain("cannot be written");
  });

  it("round-trips every permission and value from the report", () => {
    const report = sampleReport({
      autonomy: "auto",
      tools: { readTerminal: "ask", deviceIdentity: "deny", runCommand: "allow" },
      capabilities: {
        diagnostics: "deny",
        configurationRead: "ask",
        configurationWrite: "allow",
        filesystemRead: "deny",
        filesystemWrite: "allow",
        serviceControl: "ask",
        destructive: "allow",
      },
      privacy: { redactSecrets: false, sensitiveOutput: "ask", anonymize: false },
      mcp: { enabled: false, sharedSessionsOnly: false },
      audit: { enabled: false, recordOutput: false },
      approvals: { defaultScope: "session", timeoutSeconds: 600, maxLifetimeMinutes: 1440, shareBetweenAgents: false },
    });
    const built = buildAgentPolicyMarkdown(stateFromReport(report), "");
    expect(built.ok).toBe(true);
    if (!built.ok) return;
    expect(built.markdown).toContain("autonomy: auto\n");
    expect(built.markdown).toContain("  read_terminal: ask\n  device_identity: deny\n  run_command: allow\n");
    expect(built.markdown).toContain("  diagnostics: deny\n  configuration_read: ask\n  configuration_write: allow\n  filesystem_read: deny\n  filesystem_write: allow\n  service_control: ask\n  destructive: allow\n");
    expect(built.markdown).toContain("  default_scope: session\n  timeout_seconds: 600\n  max_lifetime_minutes: 1440\n");
    expect(built.markdown).toContain("  redact_secrets: false\n  sensitive_output: ask\n  anonymize: false\n");
    expect(built.markdown).toContain("mcp:\n  enabled: false\n  shared_sessions_only: false\n");
    expect(built.markdown).toContain("audit:\n  enabled: false\n  record_output: false\n");
  });

  it("omits the connections section when absent and round-trips it when present", () => {
    const without = buildAgentPolicyMarkdown(stateFromReport(sampleReport()), "");
    expect(without.ok).toBe(true);
    if (without.ok) expect(without.markdown).not.toContain("connections:");

    const report = sampleReport({
      connections: {
        listDevices: "allow",
        openSession: "ask",
        closeSession: "allow",
        reconnectSession: "deny",
        maxConcurrentSessions: 3,
        agentOwnedOnly: true,
      },
    });
    const built = buildAgentPolicyMarkdown(stateFromReport(report), "");
    expect(built.ok).toBe(true);
    if (!built.ok) return;
    expect(built.markdown).toContain(
      "connections:\n  list_devices: allow\n  open_session: ask\n  close_session: allow\n  reconnect_session: deny\n  max_concurrent_sessions: 3\n  agent_owned_only: true\n",
    );

    const state = stateFromReport(report);
    state.connections.maxConcurrentSessions = "0";
    const invalid = buildAgentPolicyMarkdown(state, "");
    expect(invalid.ok).toBe(false);
    if (!invalid.ok) {
      expect(invalid.errors[0]).toContain("Maximum concurrent agent sessions");
    }
  });
});

describe("simulation presentation", () => {
  it("orders command, tool, session and MCP rows with capabilities and classification", () => {
    const rows = simulationRows(
      sampleSimulation({
        mcp: {
          verdict: "deny",
          reasons: [{ code: "mcp_shared_only", detail: "MCP access is limited to sessions shared with MCP." }],
          capabilities: [],
          classification: "known",
          platform: null,
          tool: null,
          command: null,
        },
        effective: "deny",
      }),
    );
    expect(rows.map((row) => row.key)).toEqual(["command", "tool", "session", "mcp"]);
    expect(rows[0]).toMatchObject({
      label: 'Command "show version"',
      verdict: "allow",
      detail: "Capabilities: diagnostics · Classification: known",
    });
    expect(rows[3]!.verdict).toBe("deny");
    expect(rows[3]!.reasons[0]!.code).toBe("mcp_shared_only");
  });

  it("describes the simulated request and unknown classifications", () => {
    const unknown = simulationRows(
      sampleSimulation({
        command: sampleDecision("ask", {
          classification: "unknown_platform",
          capabilities: [],
          platform: null,
          tool: "run_command",
          command: "show version",
        }),
        effective: "ask",
      }),
    );
    expect(unknown[0]!.detail).toBe("Capabilities: none · Classification: unknown platform");
    expect(
      describeSimulationRequest({
        text: "",
        target: "mcp",
        command: "show version",
        platform: "show-cli",
        tool: "run_command",
        sharedSession: true,
      }),
    ).toBe('MCP client · run_command running "show version"');
  });
});

// ---------------------------------------------------------------------------
// DOM binding
// ---------------------------------------------------------------------------

class FakeElement {
  hidden = false;
  disabled = false;
  checked = false;
  textContent = "";
  className = "";
  value = "";
  type = "";
  id = "";
  parentElement: FakeElement | null = null;
  listeners = new Map<string, Array<(event: unknown) => unknown>>();
  children: FakeElement[] = [];
  private classes = new Set<string>();
  readonly classList = {
    toggle: (name: string, force?: boolean): boolean => {
      const on = force === undefined ? !this.classes.has(name) : force;
      if (on) this.classes.add(name);
      else this.classes.delete(name);
      return on;
    },
    contains: (name: string): boolean => this.classes.has(name),
  };

  constructor(readonly tagName: string) {}

  addEventListener(type: string, listener: (event: unknown) => unknown): void {
    const handlers = this.listeners.get(type) ?? [];
    handlers.push(listener);
    this.listeners.set(type, handlers);
  }

  async dispatch(type: string, event: unknown = {}): Promise<void> {
    for (const handler of this.listeners.get(type) ?? []) {
      await handler(event);
    }
  }

  append(...nodes: FakeElement[]): void {
    for (const node of nodes) node.parentElement = this;
    this.children.push(...nodes);
  }

  replaceChildren(...nodes: FakeElement[]): void {
    for (const child of this.children) child.parentElement = null;
    for (const node of nodes) node.parentElement = this;
    this.children = [...nodes];
  }

  before(...nodes: FakeElement[]): void {
    const parent = this.parentElement;
    if (!parent) return;
    const index = parent.children.indexOf(this);
    if (index < 0) return;
    for (const node of nodes) node.parentElement = parent;
    parent.children.splice(index, 0, ...nodes);
  }

  insertBefore(node: FakeElement, reference: FakeElement | null): void {
    const index = reference ? this.children.indexOf(reference) : -1;
    node.parentElement = this;
    if (index < 0) this.children.push(node);
    else this.children.splice(index, 0, node);
  }
}

function allText(element: FakeElement): string {
  return [element.textContent, ...element.children.map(allText)].filter(Boolean).join("\n");
}

function fakeElement<T>(value: T): FakeElement {
  return value as unknown as FakeElement;
}

function installEditorDom(omitId?: string): Map<string, FakeElement> {
  const elements = new Map<string, FakeElement>();
  for (const id of AGENT_POLICY_EDITOR_IDS) {
    if (id === omitId) continue;
    elements.set(id, new FakeElement(id));
  }
  // Defaults the markup provides before the first refresh.
  elements.get("agent-policy-sim-target")!.value = "agent";
  elements.get("agent-policy-sim-tool")!.value = "run_command";
  elements.get("agent-policy-sim-platform")!.value = "";
  elements.get("agent-policy-sim-shared")!.checked = true;
  const containers = new Map<string, FakeElement>();
  const simulator = new FakeElement("div");
  const grid = new FakeElement("div");
  const inline = new FakeElement("div");
  simulator.append(grid, inline);
  inline.append(elements.get("agent-policy-sim-run")!);
  containers.set(".agent-policy-simulator", simulator);
  containers.set(".agent-policy-grid-sim", grid);
  containers.set(".agent-policy-simulator .inline-controls", inline);
  (globalThis as unknown as { document: unknown }).document = {
    getElementById: (id: string) => {
      if (id === AGENT_POLICY_SIM_DEVICE_ID) {
        const found = allDescendants(simulator).find((node) => node.id === id);
        if (found) return found;
      }
      if (id === AGENT_POLICY_SIM_STANDALONE_ID || id === AGENT_POLICY_SIM_DEVICE_NOTE_ID) {
        const found = allDescendants(simulator).find((node) => node.id === id);
        if (found) return found;
      }
      return elements.get(id) ?? null;
    },
    createElement: (tag: string) => new FakeElement(tag),
    querySelector: (selector: string) => containers.get(selector) ?? null,
  };
  return elements;
}

function allDescendants(element: FakeElement): FakeElement[] {
  return element.children.flatMap((child) => [child, ...allDescendants(child)]);
}

interface HarnessOptions {
  text?: string;
  exists?: boolean;
  report?: AgentPolicyReport;
  body?: string;
  inspectError?: string;
  migration?: AgentPolicyMigrationPreview;
  simulation?: AgentPolicySimulateResponse;
  simulateError?: string;
  scopeStatus?: ScopeStatusView;
  scopeError?: string;
  confirm?: (message: string) => boolean;
}

function harness(options: HarnessOptions = {}) {
  const report = options.report ?? sampleReport();
  const body = options.body ?? NOTES_BODY;
  const text = options.text ?? reportMarkdown(report, body);
  const exists = options.exists ?? true;
  const elements = installEditorDom();
  const writes: string[] = [];
  const confirms: string[] = [];
  const simulations: AgentPolicySimulateRequest[] = [];
  const migrationRequests: string[] = [];
  const saved: string[] = [];
  let readCount = 0;

  const deps: AgentPolicyEditorDeps = {
    readInstructions: async (): Promise<AgentInstructions> => {
      readCount += 1;
      return { path: "/home/me/.config/sungrazer/agent.md", exists, text: exists ? text : "" };
    },
    writeInstructions: async (markdown: string): Promise<AgentStatus> => {
      writes.push(markdown);
      return {} as AgentStatus;
    },
    presets: async () => samplePresets(),
    inspect: async (draft: string): Promise<AgentPolicyInspect> => {
      if (!exists && draft === text) {
        return { ok: true, error: null, report, body };
      }
      if (options.inspectError && draft === text) {
        return { ok: false, error: options.inspectError, report: null, body: "" };
      }
      if (draft.startsWith("---\nversion: 2\nautonomy: read-only")) {
        return {
          ok: true,
          error: null,
          report: sampleReport({ autonomy: "read-only" }),
          body: draft.includes("# Observer instructions") ? "# Observer instructions\n" : body,
        };
      }
      if (draft.includes("version: 2") && draft.includes("version: 1\n") === false && options.migration?.markdown === draft) {
        return {
          ok: true,
          error: null,
          report: sampleReport({ autonomy: "confirm" }),
          body: splitAgentDocument(draft).body,
        };
      }
      return { ok: true, error: null, report, body: splitAgentDocument(draft).body || body };
    },
    simulate: async (request) => {
      simulations.push(request);
      if (options.simulateError) throw new Error(options.simulateError);
      return options.simulation ?? sampleSimulation();
    },
    migrationPreview: async (source) => {
      migrationRequests.push(source);
      return (
        options.migration ?? {
          applicable: true,
          fromVersion: 1,
          toVersion: 2,
          markdown: reportMarkdown(),
          changes: ["Schema: version 1 becomes version 2.", "Unmatched commands: the default becomes ask."],
          error: null,
        }
      );
    },
    scopeStatus: async () => {
      if (options.scopeError) throw new Error(options.scopeError);
      return options.scopeStatus ?? sampleScopeStatus();
    },
    confirm: (message) => {
      confirms.push(message);
      return (options.confirm ?? (() => true))(message);
    },
    onSaved: (markdown) => saved.push(markdown),
  };

  const editor = bindAgentPolicyEditor(deps);
  return {
    editor,
    elements,
    writes,
    confirms,
    simulations,
    migrationRequests,
    saved,
    text,
    get readCount() {
      return readCount;
    },
  };
}

describe("policy editor binding", () => {
  it("names the missing element instead of attaching listeners to null", () => {
    installEditorDom("agent-policy-save");
    expect(() => bindAgentPolicyEditor({} as AgentPolicyEditorDeps)).toThrow(/#agent-policy-save/);
  });

  it("loads a version 2 policy into the form without writing anything", async () => {
    const h = harness();
    await h.editor.refresh();
    expect(h.readCount).toBe(1);
    expect(h.elements.get("agent-policy-autonomy")!.value).toBe("confirm");
    expect(h.elements.get("agent-policy-tool-run-command")!.value).toBe("allow");
    expect(h.elements.get("agent-policy-cap-destructive")!.value).toBe("deny");
    expect(h.elements.get("agent-policy-commands-default")!.value).toBe("deny");
    expect(h.elements.get("agent-policy-commands-allow")!.value).toBe("show *\ndisplay *");
    expect(h.elements.get("agent-policy-commands-deny")!.value).toBe("commit *\nreboot");
    expect(h.elements.get("agent-policy-sessions-max-targets")!.value).toBe("1");
    expect(h.elements.get("agent-policy-sessions-require-attachment")!.checked).toBe(true);
    expect(h.elements.get("agent-policy-mcp-enabled")!.checked).toBe(true);
    expect(h.elements.get("agent-policy-usage-max-cost-per-day")!.value).toBe("10");
    expect(h.elements.get("agent-policy-usage-on-unavailable")!.value).toBe("stop");
    expect(h.elements.get("agent-policy-state")!.textContent).toBe("In sync with agent.md");
    expect(h.elements.get("agent-policy-save")!.disabled).toBe(false);
    expect(h.elements.get("agent-policy-migrate")!.hidden).toBe(true);
    expect(h.elements.get("agent-policy-markdown-preview")!.textContent).toBe(h.text);
    // Preset options come from the backend.
    expect(h.elements.get("agent-policy-preset")!.children.map((option) => option.value)).toEqual([
      "observer",
      "diagnostics",
      "custom",
    ]);
    expect(h.elements.get("agent-policy-preset")!.value).toBe("custom");
    expect(h.elements.get("agent-policy-preset-note")!.textContent).toBe("Conservative starting point.");
    expect(h.writes).toEqual([]);
  });

  it("marks edits dirty, updates the live preview, and discards back to the file", async () => {
    const h = harness();
    await h.editor.refresh();
    const autonomy = h.elements.get("agent-policy-autonomy")!;
    autonomy.value = "auto";
    await h.elements.get("agent-policy-editor")!.dispatch("input");
    expect(h.elements.get("agent-policy-state")!.textContent).toBe("Unsaved changes");
    expect(h.elements.get("agent-policy-markdown-preview")!.textContent).toContain("autonomy: auto\n");
    expect(h.editor.isDirty()).toBe(true);
    expect(h.writes).toEqual([]);

    await h.elements.get("agent-policy-discard")!.dispatch("click");
    expect(h.confirms.at(-1)).toContain("Discard the unsaved visual changes?");
    expect(h.elements.get("agent-policy-autonomy")!.value).toBe("confirm");
    expect(h.elements.get("agent-policy-state")!.textContent).toBe("In sync with agent.md");
    expect(h.writes).toEqual([]);
  });

  it("shows validation errors in the preview and refuses to save them", async () => {
    const h = harness();
    await h.editor.refresh();
    h.elements.get("agent-policy-sessions-max-targets")!.value = "0";
    await h.elements.get("agent-policy-editor")!.dispatch("input");
    expect(h.elements.get("agent-policy-markdown-preview")!.textContent).toContain("Maximum targets must be a whole number between 1 and 32.");
    await h.elements.get("agent-policy-save")!.dispatch("click");
    expect(h.confirms).toEqual([]);
    expect(h.writes).toEqual([]);
    expect(h.elements.get("agent-policy-editor-status")!.textContent).toContain("Fix these problems before saving");
    expect(h.elements.get("agent-policy-editor-status")!.classList.contains("form-error")).toBe(true);
  });

  it("asks for consent before saving and writes the generated policy only after confirmation", async () => {
    const h = harness({ confirm: () => false });
    await h.editor.refresh();
    h.elements.get("agent-policy-autonomy")!.value = "auto";
    await h.elements.get("agent-policy-editor")!.dispatch("input");
    await h.elements.get("agent-policy-save")!.dispatch("click");
    expect(h.writes).toEqual([]);
    expect(h.confirms).toHaveLength(1);
    expect(h.confirms[0]).toContain("Save this policy to agent.md?");
    expect(h.confirms[0]).toContain("Markdown instructions after the closing delimiter are kept as written");
    expect(h.elements.get("agent-policy-editor-status")!.textContent).toBe("Save cancelled. Nothing was written.");
    expect(h.saved).toEqual([]);

    h.writes.length = 0;
    const consenting = harness();
    await consenting.editor.refresh();
    consenting.elements.get("agent-policy-autonomy")!.value = "auto";
    await consenting.elements.get("agent-policy-editor")!.dispatch("input");
    await consenting.elements.get("agent-policy-save")!.dispatch("click");
    expect(consenting.writes).toHaveLength(1);
    const written = consenting.writes[0]!;
    expect(written).toContain("autonomy: auto\n");
    expect(written.endsWith(`---\n${NOTES_BODY}`)).toBe(true);
    expect(consenting.saved).toEqual([written]);
    expect(consenting.elements.get("agent-policy-editor-status")!.textContent).toBe("Policy saved to agent.md.");
    expect(consenting.elements.get("agent-policy-state")!.textContent).toBe("In sync with agent.md");
  });

  it("applies a preset to the editor while preserving the markdown body and saving nothing", async () => {
    const h = harness();
    await h.editor.refresh();
    h.elements.get("agent-policy-preset")!.value = "observer";
    await h.elements.get("agent-policy-preset")!.dispatch("change");
    expect(h.elements.get("agent-policy-preset-note")!.textContent).toBe("Read-only monitoring.");
    await h.elements.get("agent-policy-preset-apply")!.dispatch("click");
    expect(h.elements.get("agent-policy-autonomy")!.value).toBe("read-only");
    expect(h.elements.get("agent-policy-state")!.textContent).toBe("Unsaved changes");
    expect(h.elements.get("agent-policy-markdown-preview")!.textContent).toContain("autonomy: read-only\n");
    expect(h.elements.get("agent-policy-markdown-preview")!.textContent.endsWith(`---\n${NOTES_BODY}`)).toBe(true);
    expect(h.writes).toEqual([]);
    expect(h.confirms).toEqual([]);
    expect(h.elements.get("agent-policy-editor-status")!.textContent).toContain("Nothing is saved until you save the policy.");
  });

  it("asks before a preset replaces unsaved visual edits and keeps the edits when declined", async () => {
    const h = harness({ confirm: () => false });
    await h.editor.refresh();
    h.elements.get("agent-policy-autonomy")!.value = "auto";
    await h.elements.get("agent-policy-editor")!.dispatch("input");
    h.elements.get("agent-policy-preset")!.value = "observer";
    await h.elements.get("agent-policy-preset-apply")!.dispatch("click");
    expect(h.confirms[0]).toContain("Replace the unsaved visual edits with the Observer preset?");
    expect(h.elements.get("agent-policy-autonomy")!.value).toBe("auto");
    expect(h.writes).toEqual([]);
  });

  it("starts from the custom preset when no instructions file exists and says saving creates it", async () => {
    const h = harness({ exists: false });
    await h.editor.refresh();
    expect(h.elements.get("agent-policy-autonomy")!.value).toBe("confirm");
    expect(h.elements.get("agent-policy-state")!.textContent).toBe("New file — not saved yet");
    expect(h.elements.get("agent-policy-editor-status")!.textContent).toContain("No agent.md yet");
    expect(h.confirms).toEqual([]);
    await h.elements.get("agent-policy-save")!.dispatch("click");
    expect(h.confirms[0]).toContain("Create agent.md with this policy?");
    expect(h.writes).toHaveLength(1);
    expect(h.elements.get("agent-policy-state")!.textContent).toBe("In sync with agent.md");
  });

  it("reports a file the visual editor cannot parse and keeps saving disabled", async () => {
    const h = harness({ inspectError: "Line 3: Unknown autonomy 'full'." });
    await h.editor.refresh();
    expect(h.elements.get("agent-policy-editor-status")!.textContent).toContain("Line 3: Unknown autonomy 'full'.");
    expect(h.elements.get("agent-policy-editor-status")!.classList.contains("form-error")).toBe(true);
    expect(h.elements.get("agent-policy-save")!.disabled).toBe(true);
    expect(h.elements.get("agent-policy-sim-run")!.disabled).toBe(true);
    expect(h.elements.get("agent-policy-state")!.textContent).toBe("Not loaded");
    await h.elements.get("agent-policy-save")!.dispatch("click");
    await h.elements.get("agent-policy-sim-run")!.dispatch("click");
    expect(h.confirms).toEqual([]);
    expect(h.writes).toEqual([]);
    expect(h.simulations).toEqual([]);
  });
});

describe("version 1 migration preview in the editor", () => {
  const v1Text = "---\nversion: 1\nautonomy: confirm\ncommands:\n  allow: [\"show *\"]\n---\n# Notes\n\nKeep this markdown.\n";
  const v1Report = sampleReport({ version: 1, autonomy: "confirm" });
  const v1Body = "# Notes\n\nKeep this markdown.\n";

  it("shows the migration banner for a version 1 file and blocks visual saving until the preview is applied", async () => {
    const h = harness({ text: v1Text, report: v1Report, body: v1Body });
    await h.editor.refresh();
    expect(h.elements.get("agent-policy-migrate")!.hidden).toBe(false);
    expect(h.elements.get("agent-policy-migrate-text")!.textContent).toContain("schema version 1");
    expect(h.elements.get("agent-policy-save")!.disabled).toBe(true);
    await h.elements.get("agent-policy-save")!.dispatch("click");
    expect(h.elements.get("agent-policy-editor-status")!.textContent).toBe(AGENT_POLICY_MIGRATION_REQUIRED);
    expect(h.confirms).toEqual([]);
    expect(h.writes).toEqual([]);
    expect(h.migrationRequests).toEqual([]);
  });

  it("previews the migration without changing the editor state or writing the file", async () => {
    const h = harness({ text: v1Text, report: v1Report, body: v1Body });
    await h.editor.refresh();
    await h.elements.get("agent-policy-migrate-preview")!.dispatch("click");
    expect(h.migrationRequests).toEqual([v1Text]);
    expect(h.elements.get("agent-policy-migrate-text")!.textContent).toContain("Nothing has changed");
    expect(h.elements.get("agent-policy-migrate-changes")!.children.map((item) => item.textContent)).toEqual([
      "Schema: version 1 becomes version 2.",
      "Unmatched commands: the default becomes ask.",
    ]);
    expect(h.elements.get("agent-policy-migrate-markdown")!.hidden).toBe(false);
    expect(h.elements.get("agent-policy-migrate-markdown")!.textContent).toContain("version: 2");
    expect(h.elements.get("agent-policy-migrate-apply")!.disabled).toBe(false);
    // Nothing was applied, saved or changed by the preview itself.
    expect(h.elements.get("agent-policy-autonomy")!.value).toBe("confirm");
    expect(h.elements.get("agent-policy-save")!.disabled).toBe(true);
    expect(h.elements.get("agent-policy-state")!.textContent).toBe("In sync with agent.md");
    expect(h.writes).toEqual([]);
    expect(h.confirms).toEqual([]);
  });

  it("shows a failed migration preview as an error and keeps the apply button disabled", async () => {
    const h = harness({
      text: v1Text,
      report: v1Report,
      body: v1Body,
      migration: {
        applicable: false,
        fromVersion: 1,
        toVersion: 2,
        markdown: null,
        changes: [],
        error: "The generated version 2 policy did not validate: Line 4: nope.",
      },
    });
    await h.editor.refresh();
    await h.elements.get("agent-policy-migrate-preview")!.dispatch("click");
    expect(h.elements.get("agent-policy-migrate-text")!.textContent).toContain("Migration preview failed");
    expect(h.elements.get("agent-policy-migrate-apply")!.disabled).toBe(true);
    expect(h.elements.get("agent-policy-migrate-markdown")!.hidden).toBe(true);
  });

  it("loads the applied preview into the editor as an unsaved version 2 draft; saving still needs consent", async () => {
    const migrated = reportMarkdown(sampleReport(), v1Body);
    const h = harness({
      text: v1Text,
      report: v1Report,
      body: v1Body,
      migration: {
        applicable: true,
        fromVersion: 1,
        toVersion: 2,
        markdown: migrated,
        changes: ["Schema: version 1 becomes version 2."],
        error: null,
      },
    });
    h.elements.get("agent-policy-preset")!.value = "custom";
    await h.editor.refresh();
    await h.elements.get("agent-policy-migrate-preview")!.dispatch("click");
    expect(h.elements.get("agent-policy-migrate-markdown")!.textContent).toBe(migrated);
    await h.elements.get("agent-policy-migrate-apply")!.dispatch("click");
    expect(h.elements.get("agent-policy-migrate")!.hidden).toBe(true);
    expect(h.elements.get("agent-policy-save")!.disabled).toBe(false);
    expect(h.elements.get("agent-policy-state")!.textContent).toBe("Unsaved changes");
    expect(h.elements.get("agent-policy-editor-status")!.textContent).toContain("Migration preview loaded into the editor");
    expect(h.writes).toEqual([]);
    expect(h.confirms).toEqual([]);

    await h.elements.get("agent-policy-save")!.dispatch("click");
    expect(h.confirms).toHaveLength(1);
    expect(h.confirms[0]).toContain("Save this policy to agent.md?");
    expect(h.writes).toHaveLength(1);
    expect(h.writes[0]).toContain("version: 2\n");
    expect(h.writes[0]!.endsWith(`---\n${v1Body}`)).toBe(true);
    expect(migrated).toContain("version: 2\n");
  });

  it("simulates the original version 1 file until a migration preview is applied", async () => {
    const h = harness({ text: v1Text, report: v1Report, body: v1Body });
    await h.editor.refresh();
    h.elements.get("agent-policy-sim-command")!.value = "show version";
    await h.elements.get("agent-policy-sim-run")!.dispatch("click");
    expect(h.simulations).toHaveLength(1);
    expect(h.simulations[0]!.text).toBe(v1Text);
  });
});

describe("command simulator in the editor", () => {
  it("sends the live draft, platform, target, tool and MCP sharing flag, then renders explainable rows", async () => {
    const h = harness();
    await h.editor.refresh();
    h.elements.get("agent-policy-autonomy")!.value = "auto";
    await h.elements.get("agent-policy-editor")!.dispatch("input");
    h.elements.get("agent-policy-sim-command")!.value = "  show version  ";
    h.elements.get("agent-policy-sim-platform")!.value = "show-cli";
    h.elements.get("agent-policy-sim-target")!.value = "mcp";
    h.elements.get("agent-policy-sim-tool")!.value = "run_command";
    h.elements.get("agent-policy-sim-shared")!.checked = false;
    await h.elements.get("agent-policy-sim-run")!.dispatch("click");

    expect(h.simulations).toHaveLength(1);
    const request = h.simulations[0]!;
    expect(request.command).toBe("show version");
    expect(request.platform).toBe("show-cli");
    expect(request.target).toBe("mcp");
    expect(request.tool).toBe("run_command");
    expect(request.sharedSession).toBe(false);
    expect(request.text).toContain("autonomy: auto\n");
    expect(request.text.endsWith(`---\n${NOTES_BODY}`)).toBe(true);
    expect(h.writes).toEqual([]);
    expect(h.confirms).toEqual([]);

    const text = allText(h.elements.get("agent-policy-sim-result")!);
    expect(text).toContain("Overall result: Allowed automatically");
    expect(text).toContain("Command \"show version\": Allowed automatically");
    expect(text).toContain("Capabilities: diagnostics · Classification: known");
    expect(text).toContain("Tool run_command: Allowed automatically");
    expect(text).toContain("Agent session: Allowed automatically");
    expect(text).toContain("command_allow: Decision is allow.");
    expect(h.elements.get("agent-policy-sim-result")!.children[0]!.className).toContain("verdict-allow");
  });

  it("renders a policy error from a broken draft instead of a decision", async () => {
    const h = harness({
      simulation: {
        ok: false,
        policyError: "Line 4: Expected indented per-tool permissions.",
        version: null,
        channel: "agent",
        platform: null,
        command: null,
        tool: null,
        session: null,
        mcp: null,
        effective: null,
      },
    });
    await h.editor.refresh();
    h.elements.get("agent-policy-sim-command")!.value = "show version";
    await h.elements.get("agent-policy-sim-run")!.dispatch("click");
    const text = allText(h.elements.get("agent-policy-sim-result")!);
    expect(text).toContain("Policy error: Line 4: Expected indented per-tool permissions.");
    expect(text).not.toContain("Overall result");
  });

  it("refuses to simulate an invalid form and explains which field is wrong", async () => {
    const h = harness();
    await h.editor.refresh();
    h.elements.get("agent-policy-limits-commands-per-turn")!.value = "0";
    await h.elements.get("agent-policy-editor")!.dispatch("input");
    await h.elements.get("agent-policy-sim-run")!.dispatch("click");
    expect(h.simulations).toEqual([]);
    expect(h.elements.get("agent-policy-editor-status")!.textContent).toContain("Commands per turn must be a whole number between 1 and 500.");
  });

  it("surfaces a transport error from the simulator without clearing the form", async () => {
    const h = harness({ simulateError: "simulator offline" });
    await h.editor.refresh();
    h.elements.get("agent-policy-sim-command")!.value = "show version";
    await h.elements.get("agent-policy-sim-run")!.dispatch("click");
    const text = allText(h.elements.get("agent-policy-sim-result")!);
    expect(text).toContain("Simulation failed: simulator offline");
    expect(h.elements.get("agent-policy-sim-command")!.value).toBe("show version");
    expect(h.elements.get("agent-policy-autonomy")!.value).toBe("confirm");
    expect(h.writes).toEqual([]);
  });
});

describe("simulator saved device and inherited folder restrictions", () => {
  const deviceId = "a0e9c4e0-0000-4000-8000-000000000001";
  const deviceKey = `device:${deviceId}`;

  it("computes inherited local layers outermost folder first, then the device", () => {
    const status = sampleScopeStatus();
    expect(scopePolicyKeysForDevice(status, deviceId)).toEqual([
      "folder:Lab",
      "folder:Lab/Branch",
      deviceKey,
    ]);
    // Only assigned layers are listed; a malformed folder inherits nothing.
    const sparse = sampleScopeStatus({
      devices: [{ id: deviceId, name: "Edge", folder: "Lab/Branch" }],
      assignments: [
        { key: "folder:Lab/Branch", kind: "folder", policy: "", report: null, error: null },
        { key: deviceKey, kind: "device", policy: "", report: null, error: null },
      ],
    });
    expect(scopePolicyKeysForDevice(sparse, deviceId)).toEqual(["folder:Lab/Branch", deviceKey]);
    const malformed = sampleScopeStatus({
      devices: [{ id: deviceId, name: "Edge", folder: "Lab//Branch" }],
    });
    expect(scopePolicyKeysForDevice(malformed, deviceId)).toEqual([deviceKey]);
    expect(scopePolicyKeysForDevice(status, "missing-device")).toEqual([]);
  });

  it("mounts the optional device selector and notes the inherited layers", async () => {
    const h = harness();
    await h.editor.refresh();
    const select = fakeElement(h.editor.deviceSelect);
    expect(select.id).toBe(AGENT_POLICY_SIM_DEVICE_ID);
    expect(select.value).toBe("");
    expect(select.children.map((option) => option.value)).toEqual(["", deviceId]);
    expect(select.children[1]!.textContent).toBe("Lab/Branch / Edge");
    expect(h.editor.scopeNote.id).toBe(AGENT_POLICY_SIM_DEVICE_NOTE_ID);
    expect(h.editor.scopeNote.textContent).toContain("Optional: choose a saved device");
    expect(fakeElement(h.editor.standaloneCheck).disabled).toBe(true);
    // The selector is really mounted into the simulator markup, not index.html.
    expect(
      (globalThis as unknown as { document: { getElementById(id: string): FakeElement } }).document.getElementById(
        AGENT_POLICY_SIM_DEVICE_ID,
      ),
    ).toBe(select);

    select.value = deviceId;
    await select.dispatch("change");
    expect(fakeElement(h.editor.standaloneCheck).disabled).toBe(false);
    expect(h.editor.scopeNote.textContent).toContain(
      `folder:Lab → folder:Lab/Branch → ${deviceKey}`,
    );
    expect(h.editor.scopeNote.textContent).toContain("Draft policy plus saved restrictions");
  });

  it("sends the selected saved device with the draft and renders the applied scope", async () => {
    const h = harness({
      simulation: sampleSimulation({
        scope: {
          device: deviceId,
          folder: "Lab/Branch",
          keys: ["folder:Lab", "folder:Lab/Branch", deviceKey],
          standalone: false,
          error: null,
        },
      }),
    });
    await h.editor.refresh();
    fakeElement(h.editor.deviceSelect).value = deviceId;
    await fakeElement(h.editor.deviceSelect).dispatch("change");
    h.elements.get("agent-policy-sim-command")!.value = "show version";
    h.elements.get("agent-policy-sim-platform")!.value = "show-cli";
    await h.elements.get("agent-policy-sim-run")!.dispatch("click");

    expect(h.simulations).toHaveLength(1);
    expect(h.simulations[0]!.device).toBe(deviceId);
    expect(h.simulations[0]!.standalone).toBe(false);
    expect(h.simulations[0]!.text).toContain("version: 2");
    const text = allText(h.elements.get("agent-policy-sim-result")!);
    expect(text).toContain("Draft policy plus saved device and inherited folder restrictions");
    expect(text).toContain(`folder:Lab → folder:Lab/Branch → ${deviceKey}`);
  });

  it("uses standalone mode to evaluate only saved device restrictions, even with an invalid draft", async () => {
    const h = harness();
    await h.editor.refresh();
    h.elements.get("agent-policy-limits-commands-per-turn")!.value = "0";
    await h.elements.get("agent-policy-editor")!.dispatch("input");
    expect(h.elements.get("agent-policy-markdown-preview")!.textContent).toContain(
      "Commands per turn must be a whole number",
    );

    fakeElement(h.editor.deviceSelect).value = deviceId;
    await fakeElement(h.editor.deviceSelect).dispatch("change");
    fakeElement(h.editor.standaloneCheck).checked = true;
    await fakeElement(h.editor.standaloneCheck).dispatch("change");
    expect(h.editor.scopeNote.textContent).toContain("Standalone: only the saved device and folder restrictions");

    h.elements.get("agent-policy-sim-command")!.value = "show version";
    await h.elements.get("agent-policy-sim-run")!.dispatch("click");
    expect(h.simulations).toHaveLength(1);
    expect(h.simulations[0]!.standalone).toBe(true);
    expect(h.simulations[0]!.device).toBe(deviceId);
    expect(h.simulations[0]!.command).toBe("show version");
    // The loaded policy is sent unchanged; the backend ignores it in standalone mode.
    expect(h.simulations[0]!.text).toBe(h.text);
    expect(h.elements.get("agent-policy-editor-status")!.textContent).not.toContain(
      "Fix these problems before simulating",
    );
  });

  it("requires a saved device before sending standalone mode", async () => {
    const h = harness();
    await h.editor.refresh();
    expect(fakeElement(h.editor.deviceSelect).value).toBe("");
    expect(fakeElement(h.editor.standaloneCheck).disabled).toBe(true);
    // Programmatically checking the disabled control still must not send.
    fakeElement(h.editor.standaloneCheck).checked = true;
    await h.elements.get("agent-policy-sim-run")!.dispatch("click");
    expect(h.simulations).toEqual([]);
    expect(h.elements.get("agent-policy-editor-status")!.textContent).toContain(
      "Choose a saved device to evaluate its local restrictions in standalone mode.",
    );
  });

  it("keeps draft simulation working when saved devices cannot be loaded", async () => {
    const h = harness({ scopeError: "local store unreadable" });
    await h.editor.refresh();
    expect(fakeElement(h.editor.deviceSelect).children.map((option) => option.value)).toEqual([""]);
    expect(h.editor.scopeNote.textContent).toContain(
      "Saved devices could not be loaded: local store unreadable",
    );
    expect(h.editor.scopeNote.classList.contains("form-error")).toBe(true);
    expect(fakeElement(h.editor.standaloneCheck).disabled).toBe(true);

    h.elements.get("agent-policy-sim-command")!.value = "show version";
    await h.elements.get("agent-policy-sim-run")!.dispatch("click");
    expect(h.simulations).toHaveLength(1);
    expect(h.simulations[0]!.device).toBeNull();
    expect(h.simulations[0]!.standalone).toBe(false);
    expect(h.simulations[0]!.text).toContain("version: 2");
  });

  it("renders a fail-closed local scope error from the backend", async () => {
    const h = harness({
      simulation: sampleSimulation({
        effective: "deny",
        command: sampleDecision("deny", {
          reasons: [
            {
              code: "scope_restriction",
              detail: "Blocked by a device or folder policy: The scoped policy for folder:Lab is invalid.",
            },
          ],
        }),
        scope: {
          device: deviceId,
          folder: "Lab/Branch",
          keys: [],
          standalone: false,
          error: "The scoped policy for folder:Lab is invalid.",
        },
      }),
    });
    await h.editor.refresh();
    fakeElement(h.editor.deviceSelect).value = deviceId;
    await fakeElement(h.editor.deviceSelect).dispatch("change");
    h.elements.get("agent-policy-sim-command")!.value = "show version";
    await h.elements.get("agent-policy-sim-run")!.dispatch("click");
    const text = allText(h.elements.get("agent-policy-sim-result")!);
    expect(text).toContain(
      "Device/folder restrictions failed closed: The scoped policy for folder:Lab is invalid.",
    );
    expect(text).toContain(
      "scope_restriction: Blocked by a device or folder policy: The scoped policy for folder:Lab is invalid.",
    );
    expect(text).toContain("Overall result: Denied");
  });

  it("describes standalone and fail-closed scope text", () => {
    expect(
      describeSimulatedScope({
        device: deviceId,
        folder: null,
        keys: [deviceKey],
        standalone: true,
        error: null,
      }),
    ).toContain("Standalone: only saved device and folder restrictions were evaluated");
    expect(
      describeSimulatedScope({
        device: deviceId,
        folder: null,
        keys: [],
        standalone: false,
        error: "broken local policy",
      }),
    ).toBe("Device/folder restrictions failed closed: broken local policy");
  });
});
