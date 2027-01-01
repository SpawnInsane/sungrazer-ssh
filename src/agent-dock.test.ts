import { describe, expect, it } from "vitest";
// @ts-ignore -- no @types/node in this project; readFileSync exists at test time.
import { readFileSync } from "node:fs";
import indexHtml from "../index.html?raw";
import {
  AGENT_DOCK_MAX_WIDTH,
  AGENT_DOCK_MIN_WIDTH,
  agentApprovalChoices,
  agentDockAutonomyBadge,
  agentDockChipText,
  agentDockComposerState,
  agentDockIdentityLabel,
  agentDockReady,
  agentDockStatusNotice,
  agentDockToolStatusLabel,
  bindAgentDock,
  clampAgentDockWidth,
  reduceAgentDockEvent,
  type AgentDockAttachment,
  type AgentDockDeps,
} from "./agent-dock";

const styleCss: string = readFileSync(new URL("./style.css", import.meta.url), "utf8");
import type {
  AgentDeviceIdentity,
  AgentEvent,
  AgentPolicySummary,
  AgentProvider,
  AgentProviderDefaults,
  AgentStatus,
  AgentThreadView,
  ApprovalDecision,
  McpPendingApproval,
} from "./desktop";

const defaults: AgentProviderDefaults = {
  chatCompletions: "https://chat.example/v1",
  messages: "https://messages.example/v1",
  openRouter: "https://openrouter.example/v1",
  openCodeGo: "https://opencode-go.example/v1",
};

const samplePolicy: AgentPolicySummary = {
  autonomy: "confirm",
  tools: ["terminal", "files"],
  allow: ["read", "list"],
  ask: ["write", "delete", "run"],
  deny: ["rm -rf"],
};

function sampleProvider(overrides: Partial<AgentProvider> = {}): AgentProvider {
  return {
    id: "p1",
    label: "Primary",
    protocol: "chat-completions",
    baseUrl: defaults.chatCompletions,
    model: "model-a",
    sessionHeader: null,
    hasKey: true,
    ...overrides,
  };
}

function sampleStatus(overrides: Partial<AgentStatus> = {}): AgentStatus {
  return {
    providers: [],
    active: null,
    instructionsPath: "/home/me/.config/sungrazer/agent.md",
    instructionsExists: false,
    policy: null,
    policyError: null,
    providerDefaults: defaults,
    ...overrides,
  };
}

function readyStatus(overrides: Partial<AgentStatus> = {}): AgentStatus {
  return sampleStatus({
    providers: [sampleProvider()],
    active: "p1",
    instructionsExists: true,
    policy: samplePolicy,
    ...overrides,
  });
}

function unknownIdentity(): AgentDeviceIdentity {
  return { platform: null, version: null, confidence: null, method: null };
}

function showIdentity(): AgentDeviceIdentity {
  return { platform: "show-cli", version: "17.9", confidence: "high", method: "banner" };
}

function shellIdentity(): AgentDeviceIdentity {
  return { platform: "shell", version: null, confidence: "high", method: "override" };
}

const edgeOne: AgentDockAttachment = { id: "s1", name: "edge-1", kind: "ssh" };
const edgeTwo: AgentDockAttachment = { id: "s2", name: "edge-2", kind: "ssh" };
const edgeThree: AgentDockAttachment = { id: "s3", name: "edge-3", kind: "ssh" };

function mcpInfo(overrides: Partial<McpPendingApproval> = {}): McpPendingApproval {
  return {
    id: "m1",
    session: "s9",
    sessionName: "edge-9",
    command: "rm -rf /tmp/x",
    source: "mcp",
    category: "ask-rule",
    rule: "set *",
    reason: 'Matches the ask rule "set *".',
    expiresAtMs: 1_700_000_120_000,
    choices: ["once", "15min", "deny"],
    ...overrides,
  };
}

function approvalEvent(
  overrides: Partial<Extract<AgentEvent, { type: "approvalRequest" }>> = {},
): Extract<AgentEvent, { type: "approvalRequest" }> {
  return {
    type: "approvalRequest",
    id: "a1",
    callId: "t1",
    command: "ls",
    sessionId: "s1",
    sessionName: "edge-1",
    source: "agent",
    category: "ask-rule",
    rule: "set *",
    reason: 'Matches the ask rule "set *".',
    expiresAtMs: 1_700_000_120_000,
    choices: ["once", "task", "conversation", "15min", "session", "deny"],
    ...overrides,
  };
}

function threadView(threadId: string, sessions: AgentDockAttachment[]): AgentThreadView {
  return {
    threadId,
    sessions: sessions.map(({ id, name }) => ({ id, name })),
  };
}

describe("agent dock pure helpers", () => {
  it("formats the attachment chip for none, one, and several sessions", () => {
    expect(agentDockChipText([])).toBe("No session attached");
    expect(agentDockChipText([edgeOne])).toBe("Attached to edge-1 · SSH");
    expect(agentDockChipText([edgeOne, edgeTwo])).toBe(
      "Attached to 2 sessions: edge-1, edge-2",
    );
    const many = [edgeOne, edgeTwo, edgeThree, { id: "s4", name: "edge-4", kind: "ssh" }, { id: "s5", name: "edge-5", kind: "ssh" }];
    expect(agentDockChipText(many)).toBe(
      "Attached to 5 sessions: edge-1, edge-2, edge-3, +2 more",
    );
  });

  it("renders the autonomy badge from the parsed policy", () => {
    expect(agentDockAutonomyBadge(null)).toEqual({ hidden: true, text: "", auto: false });
    expect(agentDockAutonomyBadge(samplePolicy)).toEqual({
      hidden: false,
      text: "Autonomy: confirm",
      auto: false,
    });
    expect(agentDockAutonomyBadge({ ...samplePolicy, autonomy: "auto" })).toEqual({
      hidden: false,
      text: "Autonomy: auto",
      auto: true,
    });
  });

  it("requires a policy, no policy error, a provider, and an active provider", () => {
    expect(agentDockReady(null)).toBe(false);
    expect(agentDockReady(sampleStatus())).toBe(false);
    expect(agentDockReady(readyStatus({ policy: null }))).toBe(false);
    expect(agentDockReady(readyStatus({ policyError: "Line 2: bad key" }))).toBe(false);
    expect(agentDockReady(readyStatus({ providers: [] }))).toBe(false);
    expect(agentDockReady(readyStatus({ active: null }))).toBe(false);
    expect(agentDockReady(readyStatus())).toBe(true);
  });

  it("prioritises policy and provider notices", () => {
    expect(
      agentDockStatusNotice(
        readyStatus({ policyError: "Line 4: unknown policy key.", policy: null }),
      ),
    ).toBe("Line 4: unknown policy key.");
    expect(agentDockStatusNotice(readyStatus({ policy: null }))).toBe(
      "Create the agent instructions file in Settings → AI Agent.",
    );
    expect(agentDockStatusNotice(readyStatus({ providers: [] }))).toBe(
      "Add and activate a model provider in Settings → AI Agent.",
    );
    expect(agentDockStatusNotice(readyStatus({ active: null }))).toBe(
      "Add and activate a model provider in Settings → AI Agent.",
    );
    expect(agentDockStatusNotice(readyStatus())).toBe("");
    expect(agentDockStatusNotice(null)).toBe("");
  });

  it("computes composer state for ready and busy threads", () => {
    expect(agentDockComposerState(true, false)).toEqual({
      sendDisabled: false,
      stopHidden: true,
      inputDisabled: false,
    });
    expect(agentDockComposerState(true, true)).toEqual({
      sendDisabled: true,
      stopHidden: false,
      inputDisabled: true,
    });
    expect(agentDockComposerState(false, false)).toEqual({
      sendDisabled: true,
      stopHidden: true,
      inputDisabled: true,
    });
    expect(agentDockComposerState(false, true)).toEqual({
      sendDisabled: true,
      stopHidden: false,
      inputDisabled: true,
    });
  });

  it("labels tool states", () => {
    expect(agentDockToolStatusLabel("done")).toBe("Done");
    expect(agentDockToolStatusLabel("blocked")).toBe("Blocked");
    expect(agentDockToolStatusLabel("failed")).toBe("Failed");
    expect(agentDockToolStatusLabel("denied")).toBe("Denied");
    expect(agentDockToolStatusLabel("awaiting approval")).toBe("Awaiting approval");
    expect(agentDockToolStatusLabel("queued")).toBe("queued");
  });

  it("narrows usage, sensitive-output and connection approvals to run once or deny only", () => {
    const all: ApprovalDecision[] = ["once", "task", "conversation", "15min", "session", "deny"];
    const mcp: ApprovalDecision[] = ["once", "15min", "deny"];
    expect(agentApprovalChoices("usage", all, all)).toEqual(["once", "deny"]);
    expect(agentApprovalChoices("sensitive-output", all, all)).toEqual(["once", "deny"]);
    expect(agentApprovalChoices(" Sensitive-Output ", mcp, mcp)).toEqual(["once", "deny"]);
    expect(agentApprovalChoices("usage", undefined, all)).toEqual(["once", "deny"]);
    for (const category of [
      "connection_list",
      "connection_open",
      "connection_close",
      "connection_reconnect",
      " Connection_Open ",
    ]) {
      expect(agentApprovalChoices(category, all, all)).toEqual(["once", "deny"]);
      expect(agentApprovalChoices(category, mcp, mcp)).toEqual(["once", "deny"]);
      expect(agentApprovalChoices(category, undefined, all)).toEqual(["once", "deny"]);
    }
    expect(agentApprovalChoices("ask-rule", mcp, all)).toEqual(mcp);
    expect(agentApprovalChoices("ask-rule", undefined, all)).toEqual(all);
  });

  it("reduces one-shot approval event categories to once and deny", () => {
    const all: ApprovalDecision[] = ["once", "task", "conversation", "15min", "session", "deny"];
    for (const category of [
      "usage",
      "sensitive-output",
      "connection_list",
      "connection_open",
      "connection_close",
      "connection_reconnect",
    ]) {
      const op = reduceAgentDockEvent(
        approvalEvent({ id: "a1", category, choices: all }),
      );
      expect(op.kind).toBe("approvalRequest");
      if (op.kind === "approvalRequest") expect(op.choices).toEqual(["once", "deny"]);
    }
  });

  it("labels the device identity from the detected platform, version, and method", () => {
    const unknown: AgentDeviceIdentity = { platform: null, version: null, confidence: null, method: null };
    expect(agentDockIdentityLabel(null)).toBe("Platform: unknown");
    expect(agentDockIdentityLabel(unknown)).toBe("Platform: unknown");
    expect(
      agentDockIdentityLabel({
        platform: "show-cli",
        version: "17.9",
        confidence: "high",
        method: "banner",
      }),
    ).toBe("Show-style CLI 17.9 · detected by banner");
    expect(
      agentDockIdentityLabel({ platform: "display-cli", version: null, confidence: "medium", method: "probe" }),
    ).toBe("Display-style CLI · confirmed by probe");
    expect(
      agentDockIdentityLabel({ platform: "shell", version: null, confidence: "high", method: "override" }),
    ).toBe("Shell · set manually");
    expect(
      agentDockIdentityLabel({ platform: "show-cli", version: null, confidence: "low", method: "prompt" }),
    ).toBe("Show-style CLI · guessed from prompt");
    expect(
      agentDockIdentityLabel({ platform: "shell", version: null, confidence: "low", method: null }),
    ).toBe("Shell · unknown");
  });

  it("reduces agent events into display operations", () => {
    expect(reduceAgentDockEvent({ type: "text", text: "hello" })).toEqual({
      kind: "text",
      text: "hello",
    });
    expect(
      reduceAgentDockEvent({
        type: "toolStart",
        id: "t1",
        tool: "read_terminal",
        summary: '{"lines":120}',
      }),
    ).toEqual({
      kind: "toolStart",
      id: "t1",
      tool: "read_terminal",
      summary: '{"lines":120}',
      statusLabel: "Running…",
    });
    expect(
      reduceAgentDockEvent({ type: "toolEnd", id: "t1", status: "done", output: "ok" }),
    ).toEqual({
      kind: "toolEnd",
      id: "t1",
      status: "done",
      statusLabel: "Done",
      output: "ok",
    });
    expect(
      reduceAgentDockEvent({
        type: "approvalRequest",
        id: "a1",
        callId: "t1",
        command: "rm -rf /tmp/x",
        sessionId: "s1",
        sessionName: "edge-1",
      }),
    ).toEqual({
      kind: "approvalRequest",
      id: "a1",
      callId: "t1",
      command: "rm -rf /tmp/x",
      sessionId: "s1",
      sessionName: "edge-1",
      source: "agent",
      category: "",
      rule: null,
      reason: "",
      expiresAtMs: 0,
      choices: ["once", "task", "conversation", "15min", "session", "deny"],
    });
    expect(reduceAgentDockEvent({ type: "turnComplete", cancelled: true })).toEqual({
      kind: "turnComplete",
      cancelled: true,
    });
    expect(reduceAgentDockEvent({ type: "error", message: "boom" })).toEqual({
      kind: "error",
      message: "boom",
    });
  });
});

const dockElementIds = [
  "agent-dock-toggle",
  "agent-dock",
  "agent-dock-badge",
  "agent-dock-minimize",
  "agent-dock-chip",
  "agent-dock-attach",
  "agent-dock-attach-all",
  "agent-dock-new",
  "agent-dock-sessions-picker",
  "agent-dock-session-options",
  "agent-dock-attach-selected",
  "agent-dock-identity-row",
  "agent-dock-identity",
  "agent-dock-platform",
  "agent-dock-extra-identities",
  "agent-dock-notice",
  "agent-dock-messages",
  "agent-dock-form",
  "agent-dock-input",
  "agent-dock-send",
  "agent-dock-stop",
  "agent-dock-resizer",
];

class FakeElement {
  hidden = false;
  disabled = false;
  checked = false;
  type = "";
  textContent = "";
  innerHTML = "";
  value = "";
  className = "";
  scrollTop = 0;
  scrollHeight = 0;
  focused = false;
  parent: FakeElement | null = null;
  innerWidth = 1440;
  readonly dataset: Record<string, string> = {};
  readonly children: FakeElement[] = [];
  readonly attributes = new Map<string, string>();
  readonly listeners = new Map<string, Array<(event: unknown) => unknown>>();
  private classes = new Set<string>();
  readonly style = {
    properties: new Map<string, string>(),
    setProperty: (name: string, value: string): void => {
      this.style.properties.set(name, value);
    },
    removeProperty: (name: string): void => {
      this.style.properties.delete(name);
    },
    getPropertyValue: (name: string): string => this.style.properties.get(name) ?? "",
  };

  constructor(readonly tagOrId: string) {}

  getBoundingClientRect(): { width: number; height: number; left: number; right: number; top: number; bottom: number; x: number; y: number } {
    const configured = Number.parseFloat(
      (globalThis as unknown as { __fakeWidth?: string }).__fakeWidth ?? "",
    );
    const width = Number.isFinite(configured) ? configured : 440;
    return { width, height: 700, left: 1000, right: 1000 + width, top: 0, bottom: 700, x: 1000, y: 0 };
  }

  readonly classList = {
    toggle: (name: string, force?: boolean): boolean => {
      const on = force === undefined ? !this.classes.has(name) : force;
      if (on) this.classes.add(name);
      else this.classes.delete(name);
      return on;
    },
    add: (name: string): void => {
      this.classes.add(name);
    },
    remove: (name: string): void => {
      this.classes.delete(name);
    },
    contains: (name: string): boolean => this.classes.has(name),
  };

  addEventListener(type: string, listener: (event: unknown) => unknown): void {
    const handlers = this.listeners.get(type) ?? [];
    handlers.push(listener);
    this.listeners.set(type, handlers);
  }

  async dispatch(type: string, event: Record<string, unknown> = {}): Promise<void> {
    const evt = { preventDefault: () => undefined, ...event };
    for (const handler of this.listeners.get(type) ?? []) {
      await handler(evt);
    }
  }

  append(...nodes: FakeElement[]): void {
    for (const node of nodes) node.parent = this;
    this.children.push(...nodes);
  }

  replaceChildren(...nodes: FakeElement[]): void {
    for (const child of this.children) child.parent = null;
    this.children.length = 0;
    for (const node of nodes) node.parent = this;
    this.children.push(...nodes);
  }

  remove(): void {
    const parent = this.parent;
    if (!parent) return;
    const index = parent.children.indexOf(this);
    if (index >= 0) parent.children.splice(index, 1);
    this.parent = null;
  }

  setAttribute(name: string, value: string): void {
    this.attributes.set(name, value);
  }

  removeAttribute(name: string): void {
    this.attributes.delete(name);
  }

  getAttribute(name: string): string | null {
    return this.attributes.get(name) ?? null;
  }

  focus(): void {
    this.focused = true;
  }
}

function installAgentDom(omitId?: string): Map<string, FakeElement> {
  const elements = new Map<string, FakeElement>();
  for (const id of dockElementIds) {
    if (id === omitId) continue;
    elements.set(id, new FakeElement(id));
  }
  elements.get("agent-dock")!.hidden = true;
  elements.get("agent-dock-badge")!.hidden = true;
  elements.get("agent-dock-notice")!.hidden = true;
  elements.get("agent-dock-stop")!.hidden = true;
  elements.get("agent-dock-extra-identities")!.hidden = true;
  elements.get("agent-dock-toggle")?.setAttribute("aria-pressed", "false");
  const surface = new FakeElement("terminal-surface");
  elements.set("terminal-surface", surface);
  const documentLike = {
    getElementById: (id: string) => elements.get(id) ?? null,
    createElement: (tag: string) => new FakeElement(tag),
    querySelector: (selector: string) => (selector === ".terminal-surface" ? surface : null),
  };
  (globalThis as unknown as { document: unknown }).document = documentLike;
  const fakeWindow = new FakeElement("window");
  (globalThis as unknown as { window: unknown }).window = fakeWindow;
  return elements;
}

function testDeps(overrides: Partial<AgentDockDeps> = {}): AgentDockDeps {
  return {
    chat: async () => undefined,
    cancel: async () => undefined,
    newConversation: async () => undefined,
    approve: async () => undefined,
    status: async () => readyStatus(),
    deviceIdentity: async () => unknownIdentity(),
    setPlatformOverride: async () => unknownIdentity(),
    attachSessions: async (sessions) =>
      threadView(
        `thread-${sessions.map((session) => session.id).join("-")}`,
        sessions,
      ),
    threadForSession: async () => null,
    sessionEnded: async () => undefined,
    activeSession: () => edgeOne,
    openSessions: () => [edgeOne, edgeTwo],
    mcpPendingApprovals: async () => [],
    approveMcp: async () => undefined,
    openExternalUrl: async () => undefined,
    ...overrides,
  };
}

interface ChatTurn {
  threadId: string;
  message: string;
  onEvent: (event: AgentEvent) => void;
  resolve: () => void;
  reject: (reason: unknown) => void;
}

function chatHarness() {
  const turns: ChatTurn[] = [];
  const chat: AgentDockDeps["chat"] = (threadId, message, onEvent) =>
    new Promise<void>((resolve, reject) => {
      turns.push({ threadId, message, onEvent, resolve, reject });
    });
  return { chat, turns };
}

function flush(): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, 0));
}

async function startTurn(
  elements: Map<string, FakeElement>,
  harness: ReturnType<typeof chatHarness>,
  handle: ReturnType<typeof bindAgentDock>,
  message = "run",
): Promise<ChatTurn> {
  await handle.refreshStatus();
  elements.get("agent-dock-input")!.value = message;
  await elements.get("agent-dock-form")!.dispatch("submit");
  await flush();
  return harness.turns[harness.turns.length - 1];
}

describe("agent dock markup contract", () => {
  it("keeps every dock element id present and unique in index.html", () => {
    const ids = [...indexHtml.matchAll(/\bid=["']([^"']+)["']/g)].map((match) => match[1]);
    for (const id of dockElementIds) {
      expect(ids.filter((candidate) => candidate === id)).toHaveLength(1);
    }
  });
});

describe("agent dock layout", () => {
  it("clamps the dock width to the readable range", () => {
    expect(clampAgentDockWidth(100, 1440)).toBe(AGENT_DOCK_MIN_WIDTH);
    expect(clampAgentDockWidth(380, 1440)).toBe(380);
    expect(clampAgentDockWidth(900, 1440)).toBe(AGENT_DOCK_MAX_WIDTH);
    expect(clampAgentDockWidth(Number.NaN, 1440)).toBe(AGENT_DOCK_MIN_WIDTH);
  });

  it("follows a narrow viewport", () => {
    expect(clampAgentDockWidth(500, 900)).toBe(405);
    expect(clampAgentDockWidth(400, 400)).toBe(AGENT_DOCK_MIN_WIDTH);
  });

  it("reserves a grid column instead of overlaying the terminal", () => {
    expect(styleCss).toMatch(/\.terminal-surface\s*\{[^}]*display:\s*grid/);
    expect(styleCss).toMatch(/\.terminal-surface\.agent-dock-open\s*\{[^}]*grid-template-columns:[^;]*--agent-dock-width/);
    const rule = styleCss.match(/(?:^|\n)\.agent-dock\s*\{([^}]*)\}/)?.[1] ?? "";
    expect(rule).not.toContain("position: absolute");
    expect(rule).toContain("min-width: 0");
  });

  it("opens and closes with the surface class and resets width on double-click", async () => {
    const elements = installAgentDom();
    const surface = elements.get("terminal-surface")!;
    const handle = bindAgentDock(testDeps());
    expect(surface.classList.contains("agent-dock-open")).toBe(false);

    await elements.get("agent-dock-toggle")!.dispatch("click");
    expect(surface.classList.contains("agent-dock-open")).toBe(true);

    await elements.get("agent-dock-minimize")!.dispatch("click");
    expect(surface.classList.contains("agent-dock-open")).toBe(false);

    handle.open();
    expect(surface.classList.contains("agent-dock-open")).toBe(true);
  });

  it("drags and resizes the dock width, clamps on window resize, and resets", async () => {
    const elements = installAgentDom();
    const surface = elements.get("terminal-surface")!;
    const resizer = elements.get("agent-dock-resizer")!;
    bindAgentDock(testDeps());
    await elements.get("agent-dock-toggle")!.dispatch("click");

    await resizer.dispatch("pointerdown", { button: 0, pointerId: 1, clientX: 1000 });
    await resizer.dispatch("pointermove", { pointerId: 1, clientX: 900 });
    expect(surface.style.getPropertyValue("--agent-dock-width")).toBe("540px");
    expect(surface.classList.contains("agent-dock-resizing")).toBe(true);
    expect(resizer.getAttribute("aria-valuenow")).toBe("540");
    await resizer.dispatch("pointerup", { pointerId: 1, clientX: 900 });
    expect(surface.classList.contains("agent-dock-resizing")).toBe(false);

    const fakeWindow = (globalThis as unknown as { window: FakeElement }).window;
    fakeWindow.innerWidth = 1000;
    await fakeWindow.dispatch("resize");
    expect(surface.style.getPropertyValue("--agent-dock-width")).toBe("450px");

    await resizer.dispatch("dblclick");
    expect(surface.style.getPropertyValue("--agent-dock-width")).toBe("");
  });

  it("supports keyboard resizing and reset on the dock separator", async () => {
    const elements = installAgentDom();
    const surface = elements.get("terminal-surface")!;
    const resizer = elements.get("agent-dock-resizer")!;
    bindAgentDock(testDeps());
    await elements.get("agent-dock-toggle")!.dispatch("click");

    await resizer.dispatch("keydown", { key: "ArrowLeft" });
    expect(surface.style.getPropertyValue("--agent-dock-width")).toBe("456px");
    await resizer.dispatch("keydown", { key: "Home" });
    expect(surface.style.getPropertyValue("--agent-dock-width")).toBe(`${AGENT_DOCK_MIN_WIDTH}px`);
    await resizer.dispatch("keydown", { key: "End" });
    expect(surface.style.getPropertyValue("--agent-dock-width")).toBe(`${AGENT_DOCK_MAX_WIDTH}px`);
    await resizer.dispatch("keydown", { key: "Enter" });
    expect(surface.style.getPropertyValue("--agent-dock-width")).toBe("");
  });
});

describe("agent dock binding", () => {
  it("names the missing element instead of attaching listeners to null", () => {
    installAgentDom("agent-dock-toggle");
    expect(() => bindAgentDock(testDeps())).toThrow(/#agent-dock-toggle/);
  });

  it("toggles the drawer, mirrors aria-pressed, and closes with minimize", async () => {
    const elements = installAgentDom();
    const handle = bindAgentDock(testDeps());
    const panel = elements.get("agent-dock")!;
    const toggle = elements.get("agent-dock-toggle")!;
    expect(panel.hidden).toBe(true);

    await toggle.dispatch("click");
    expect(panel.hidden).toBe(false);
    expect(toggle.getAttribute("aria-pressed")).toBe("true");
    await flush();

    await elements.get("agent-dock-minimize")!.dispatch("click");
    expect(panel.hidden).toBe(true);
    expect(toggle.getAttribute("aria-pressed")).toBe("false");

    handle.open();
    expect(panel.hidden).toBe(false);
    expect(toggle.getAttribute("aria-pressed")).toBe("true");
    await flush();
    handle.toggle();
    expect(panel.hidden).toBe(true);
    expect(toggle.getAttribute("aria-pressed")).toBe("false");
    handle.toggle();
    expect(panel.hidden).toBe(false);
    await flush();
  });

  it("renders status badges, notices, and composer state for each readiness reason", async () => {
    const elements = installAgentDom();
    const notice = elements.get("agent-dock-notice")!;
    const badge = elements.get("agent-dock-badge")!;
    const send = elements.get("agent-dock-send")!;
    const input = elements.get("agent-dock-input")!;
    const stop = elements.get("agent-dock-stop")!;

    let current = readyStatus({ policyError: "Line 4: unknown policy key.", policy: null });
    const handle = bindAgentDock(testDeps({ status: async () => current }));

    await handle.refreshStatus();
    expect(notice.textContent).toBe("Line 4: unknown policy key.");
    expect(notice.hidden).toBe(false);
    expect(badge.hidden).toBe(true);
    expect(send.disabled).toBe(true);
    expect(input.disabled).toBe(true);
    expect(stop.hidden).toBe(true);

    current = readyStatus({ policy: null });
    await handle.refreshStatus();
    expect(notice.textContent).toBe(
      "Create the agent instructions file in Settings → AI Agent.",
    );

    current = readyStatus({ providers: [] });
    await handle.refreshStatus();
    expect(notice.textContent).toBe(
      "Add and activate a model provider in Settings → AI Agent.",
    );

    current = readyStatus({ active: null });
    await handle.refreshStatus();
    expect(notice.textContent).toBe(
      "Add and activate a model provider in Settings → AI Agent.",
    );

    current = readyStatus();
    await handle.refreshStatus();
    expect(notice.hidden).toBe(true);
    expect(badge.hidden).toBe(false);
    expect(badge.textContent).toBe("Autonomy: confirm");
    expect(badge.classList.contains("auto")).toBe(false);
    expect(send.disabled).toBe(false);
    expect(input.disabled).toBe(false);
    expect(stop.hidden).toBe(true);

    current = readyStatus({ policy: { ...samplePolicy, autonomy: "auto" } });
    await handle.refreshStatus();
    expect(badge.textContent).toBe("Autonomy: auto");
    expect(badge.classList.contains("auto")).toBe(true);

    await handle.refreshStatus();
    expect(input.focused).toBe(false);
    handle.open();
    await flush();
    expect(input.focused).toBe(true);
  });

  it("auto-attaches on the first send and sends the trimmed message", async () => {
    const elements = installAgentDom();
    const calls: Array<[string, string]> = [];
    const attached: string[][] = [];
    const conversations: string[] = [];
    const deps = testDeps({
      attachSessions: async (sessions) => {
        attached.push(sessions.map((session) => session.id));
        return threadView("thread-s1", sessions);
      },
      chat: async (threadId, message) => {
        calls.push([threadId, message]);
      },
      newConversation: async (threadId) => {
        conversations.push(threadId);
      },
    });
    const handle = bindAgentDock(deps);
    await handle.refreshStatus();
    const input = elements.get("agent-dock-input")!;
    input.value = "  show version  ";
    await elements.get("agent-dock-form")!.dispatch("submit");
    await flush();

    expect(attached).toEqual([["s1"]]);
    expect(conversations).toEqual([]);
    expect(calls).toEqual([["thread-s1", "show version"]]);
    expect(elements.get("agent-dock-chip")!.textContent).toBe("Attached to edge-1 · SSH");
    expect(input.value).toBe("");
    const messages = elements.get("agent-dock-messages")!;
    expect(messages.children).toHaveLength(1);
    expect(messages.children[0].className).toBe("agent-message user");
    expect(messages.children[0].textContent).toBe("show version");
    expect(elements.get("agent-dock-send")!.disabled).toBe(false);
    expect(elements.get("agent-dock-input")!.disabled).toBe(false);
    expect(elements.get("agent-dock-stop")!.hidden).toBe(true);
  });

  it("shows a notice and skips chat when no SSH session is active", async () => {
    const elements = installAgentDom();
    let chats = 0;
    let conversations = 0;
    let attaches = 0;
    const handle = bindAgentDock(
      testDeps({
        activeSession: () => null,
        chat: async () => {
          chats += 1;
        },
        newConversation: async () => {
          conversations += 1;
        },
        attachSessions: async (sessions) => {
          attaches += 1;
          return threadView(`thread-${sessions[0].id}`, sessions);
        },
      }),
    );
    await handle.refreshStatus();
    const input = elements.get("agent-dock-input")!;
    input.value = "hello";
    await elements.get("agent-dock-form")!.dispatch("submit");
    await flush();

    expect(chats).toBe(0);
    expect(conversations).toBe(0);
    expect(attaches).toBe(0);
    expect(elements.get("agent-dock-notice")!.textContent).toBe(
      "Open an SSH session in the active tab to attach the agent.",
    );
    expect(elements.get("agent-dock-notice")!.hidden).toBe(false);
    expect(input.value).toBe("hello");
    expect(elements.get("agent-dock-messages")!.children).toHaveLength(0);
  });

  it("ignores blank input and sends on Ctrl+Enter only", async () => {
    const elements = installAgentDom();
    const calls: Array<[string, string]> = [];
    const handle = bindAgentDock(
      testDeps({
        chat: async (threadId, message) => {
          calls.push([threadId, message]);
        },
      }),
    );
    await handle.refreshStatus();
    const input = elements.get("agent-dock-input")!;
    input.value = "   ";
    await elements.get("agent-dock-form")!.dispatch("submit");
    await flush();
    expect(calls).toHaveLength(0);

    input.value = "hello";
    await input.dispatch("keydown", { key: "Enter" });
    await flush();
    expect(calls).toHaveLength(0);

    await input.dispatch("keydown", { key: "Enter", ctrlKey: true });
    await flush();
    expect(calls).toEqual([["thread-s1", "hello"]]);
  });

  it("appends assistant text, tool cards with output, errors, and turn completion", async () => {
    const elements = installAgentDom();
    const harness = chatHarness();
    const handle = bindAgentDock(testDeps({ chat: harness.chat }));
    await handle.refreshStatus();
    const input = elements.get("agent-dock-input")!;
    const send = elements.get("agent-dock-send")!;
    const stop = elements.get("agent-dock-stop")!;
    const messages = elements.get("agent-dock-messages")!;

    input.value = "check";
    await elements.get("agent-dock-form")!.dispatch("submit");
    await flush();
    expect(harness.turns).toHaveLength(1);
    expect(send.disabled).toBe(true);
    expect(stop.hidden).toBe(false);
    expect(input.disabled).toBe(true);

    const turn = harness.turns[0];
    turn.onEvent({ type: "text", text: "Working on it" });
    expect(messages.children.at(-1)?.className).toBe("agent-message assistant");
    expect(messages.children.at(-1)?.innerHTML).toBe("<p>Working on it</p>");

    turn.onEvent({ type: "text", text: "## Summary\n\n- **done**\n- `show version`" });
    const markdown = messages.children.at(-1);
    expect(markdown?.className).toBe("agent-message assistant");
    expect(markdown?.innerHTML).toBe(
      '<h2>Summary</h2><ul><li><strong>done</strong></li><li><code>show version</code></li></ul>',
    );

    turn.onEvent({
      type: "toolStart",
      id: "t1",
      tool: "read_terminal",
      summary: '{"lines":120}',
    });
    const card = messages.children.at(-1)!;
    expect(card.className).toBe("agent-tool-card");
    expect(card.dataset.toolId).toBe("t1");
    const header = card.children[0];
    expect(header.className).toBe("agent-tool-header");
    expect(header.children[0].textContent).toBe("read_terminal");
    expect(header.children[1].tagOrId).toBe("code");
    expect(header.children[1].textContent).toBe('{"lines":120}');
    expect(header.children[2].textContent).toBe("Running…");

    turn.onEvent({ type: "toolEnd", id: "t1", status: "done", output: "show version output" });
    expect(header.children[2].textContent).toBe("Done");
    const details = card.children.at(-1)!;
    expect(details.tagOrId).toBe("details");
    expect(details.className).toBe("agent-tool-output");
    expect(details.children[0].textContent).toBe("Output");
    expect(details.children[1].tagOrId).toBe("pre");
    expect(details.children[1].textContent).toBe("show version output");

    turn.onEvent({ type: "toolEnd", id: "t1", status: "blocked", output: "" });
    expect(header.children[2].textContent).toBe("Blocked");
    expect(card.children).toHaveLength(2);

    turn.onEvent({ type: "error", message: "Endpoint unreachable." });
    expect(messages.children.at(-1)?.className).toBe("agent-message error");
    expect(messages.children.at(-1)?.textContent).toBe("Endpoint unreachable.");

    turn.onEvent({ type: "turnComplete", cancelled: false });
    expect(send.disabled).toBe(false);
    expect(stop.hidden).toBe(true);
    expect(input.disabled).toBe(false);
    turn.resolve();
    await flush();

    input.value = "again";
    await elements.get("agent-dock-form")!.dispatch("submit");
    await flush();
    const second = harness.turns[1];
    second.onEvent({ type: "turnComplete", cancelled: true });
    expect(messages.children.at(-1)?.className).toBe("agent-note");
    expect(messages.children.at(-1)?.textContent).toBe("Stopped.");
    second.resolve();
    await flush();
  });

  it("calls cancel only while the active thread is busy and keeps busy until turn completion", async () => {
    const elements = installAgentDom();
    const harness = chatHarness();
    const cancelled: string[] = [];
    const handle = bindAgentDock(
      testDeps({
        chat: harness.chat,
        cancel: async (threadId) => {
          cancelled.push(threadId);
        },
      }),
    );
    await handle.refreshStatus();
    const stop = elements.get("agent-dock-stop")!;
    const send = elements.get("agent-dock-send")!;
    await stop.dispatch("click");
    expect(cancelled).toEqual([]);

    elements.get("agent-dock-input")!.value = "run";
    await elements.get("agent-dock-form")!.dispatch("submit");
    await flush();
    expect(send.disabled).toBe(true);
    expect(stop.hidden).toBe(false);

    await stop.dispatch("click");
    await flush();
    expect(cancelled).toEqual(["thread-s1"]);
    expect(stop.hidden).toBe(false);
    expect(send.disabled).toBe(true);

    harness.turns[0].onEvent({ type: "turnComplete", cancelled: true });
    expect(stop.hidden).toBe(true);
    expect(send.disabled).toBe(false);
    harness.turns[0].resolve();
    await flush();
  });

  it("attaches to a different active tab, cancels the busy thread, and ignores late events on the visible thread", async () => {
    const elements = installAgentDom();
    const harness = chatHarness();
    const attached: string[][] = [];
    const conversations: string[] = [];
    const cancelled: string[] = [];
    let active: AgentDockAttachment | null = edgeOne;
    const handle = bindAgentDock(
      testDeps({
        chat: harness.chat,
        activeSession: () => active,
        attachSessions: async (sessions) => {
          attached.push(sessions.map((session) => session.id));
          return threadView(`thread-${sessions.map((session) => session.id).join("-")}`, sessions);
        },
        newConversation: async (threadId) => {
          conversations.push(threadId);
        },
        cancel: async (threadId) => {
          cancelled.push(threadId);
        },
      }),
    );
    await handle.refreshStatus();
    const messages = elements.get("agent-dock-messages")!;
    const chip = elements.get("agent-dock-chip")!;
    const notice = elements.get("agent-dock-notice")!;

    await elements.get("agent-dock-attach")!.dispatch("click");
    await flush();
    expect(attached).toEqual([["s1"]]);
    expect(conversations).toEqual([]);
    expect(chip.textContent).toBe("Attached to edge-1 · SSH");
    expect(notice.textContent).toBe("Attached to edge-1.");

    await elements.get("agent-dock-attach")!.dispatch("click");
    await flush();
    expect(notice.textContent).toBe("Already attached to this session.");

    elements.get("agent-dock-input")!.value = "first";
    await elements.get("agent-dock-form")!.dispatch("submit");
    await flush();
    const oldTurn = harness.turns[0];
    oldTurn.onEvent({ type: "text", text: "old reply" });
    expect(messages.children).toHaveLength(2);

    active = edgeTwo;
    await elements.get("agent-dock-attach")!.dispatch("click");
    await flush();
    expect(cancelled).toEqual(["thread-s1"]);
    expect(attached).toEqual([["s1"], ["s2"]]);
    expect(conversations).toEqual([]);
    expect(chip.textContent).toBe("Attached to edge-2 · SSH");
    expect(notice.textContent).toBe("Attached to edge-2.");
    expect(messages.children).toHaveLength(0);
    expect(elements.get("agent-dock-send")!.disabled).toBe(false);
    expect(elements.get("agent-dock-input")!.disabled).toBe(false);
    expect(elements.get("agent-dock-input")!.focused).toBe(true);

    oldTurn.onEvent({ type: "text", text: "late reply" });
    oldTurn.onEvent({ type: "error", message: "late error" });
    expect(messages.children).toHaveLength(0);
    oldTurn.resolve();
    await flush();
    expect(elements.get("agent-dock-send")!.disabled).toBe(false);
    expect(chip.textContent).toBe("Attached to edge-2 · SSH");
  });

  it("attaches to all open sessions, shows the multi-session chip and notices, and renders extra identities", async () => {
    const elements = installAgentDom();
    const attached: string[][] = [];
    const seenIdentities: string[] = [];
    const handle = bindAgentDock(
      testDeps({
        openSessions: () => [edgeOne, edgeTwo],
        attachSessions: async (sessions) => {
          attached.push(sessions.map((session) => session.id));
          return threadView("thread-s1-s2", sessions);
        },
        deviceIdentity: async (sessionId) => {
          seenIdentities.push(sessionId);
          return sessionId === "s1" ? showIdentity() : shellIdentity();
        },
      }),
    );
    await handle.refreshStatus();
    await elements.get("agent-dock-attach-all")!.dispatch("click");
    await flush();

    expect(attached).toEqual([["s1", "s2"]]);
    expect(elements.get("agent-dock-chip")!.textContent).toBe(
      "Attached to 2 sessions: edge-1, edge-2",
    );
    expect(elements.get("agent-dock-notice")!.textContent).toBe(
      "Attached to 2 sessions: edge-1, edge-2.",
    );
    expect(seenIdentities.sort()).toEqual(["s1", "s2"]);
    expect(elements.get("agent-dock-identity")!.textContent).toBe(
      "Show-style CLI 17.9 · detected by banner",
    );
    const extra = elements.get("agent-dock-extra-identities")!;
    expect(extra.hidden).toBe(false);
    expect(extra.children).toHaveLength(1);
    const row = extra.children[0];
    expect(row.className).toBe("agent-dock-identity-row agent-dock-extra-identity");
    expect(row.children[0].className).toBe("agent-dock-identity");
    expect(row.children[0].textContent).toContain("edge-2");
    expect(row.children[0].textContent).toContain("Shell · set manually");
    expect(row.children[1].className).toBe("agent-dock-platform");
    expect(row.children[1].value).toBe("shell");
    expect(row.children[1].disabled).toBe(false);
  });

  it("shows a notice when attaching to all finds no open sessions", async () => {
    const elements = installAgentDom();
    let attaches = 0;
    const handle = bindAgentDock(
      testDeps({
        openSessions: () => [],
        attachSessions: async (sessions) => {
          attaches += 1;
          return threadView("thread-none", sessions);
        },
      }),
    );
    await handle.refreshStatus();
    await elements.get("agent-dock-attach-all")!.dispatch("click");
    await flush();
    expect(attaches).toBe(0);
    expect(elements.get("agent-dock-notice")!.textContent).toBe(
      "No active SSH sessions to attach.",
    );
    expect(elements.get("agent-dock-chip")!.textContent).toBe("No session attached");
  });

  it("renders the session picker with checkboxes and attaches only the checked subset", async () => {
    const elements = installAgentDom();
    const attached: string[][] = [];
    const handle = bindAgentDock(
      testDeps({
        openSessions: () => [edgeOne, edgeTwo],
        attachSessions: async (sessions) => {
          attached.push(sessions.map((session) => session.id));
          return threadView(`thread-${sessions.map((session) => session.id).join("-")}`, sessions);
        },
      }),
    );
    await handle.refreshStatus();
    const options = elements.get("agent-dock-session-options")!;
    await elements.get("agent-dock-sessions-picker")!.dispatch("toggle");
    expect(options.children).toHaveLength(2);
    expect(options.children[0].className).toBe("agent-dock-session-option");
    expect(options.children[0].children[0].type).toBe("checkbox");
    expect(options.children[0].children[0].value).toBe("s1");
    expect(options.children[0].children[1].textContent).toBe("edge-1");
    expect(options.children[1].children[0].value).toBe("s2");

    await elements.get("agent-dock-attach-selected")!.dispatch("click");
    await flush();
    expect(attached).toEqual([]);
    expect(elements.get("agent-dock-notice")!.textContent).toBe("Select at least one session.");

    options.children[1].children[0].checked = true;
    await elements.get("agent-dock-attach-selected")!.dispatch("click");
    await flush();
    expect(attached).toEqual([["s2"]]);
    expect(elements.get("agent-dock-chip")!.textContent).toBe("Attached to edge-2 · SSH");
    expect(elements.get("agent-dock-notice")!.textContent).toBe("Attached to edge-2.");
  });

  it("applies a platform override to an extra attached session", async () => {
    const elements = installAgentDom();
    const overrides: Array<[string, string | null]> = [];
    const handle = bindAgentDock(
      testDeps({
        attachSessions: async (sessions) => threadView("thread-s1-s2", sessions),
        deviceIdentity: async (sessionId) => (sessionId === "s1" ? showIdentity() : unknownIdentity()),
        setPlatformOverride: async (sessionId, platform) => {
          overrides.push([sessionId, platform]);
          return showIdentity();
        },
      }),
    );
    await handle.refreshStatus();
    await elements.get("agent-dock-attach-all")!.dispatch("click");
    await flush();

    const extra = elements.get("agent-dock-extra-identities")!;
    const select = extra.children[0].children[1];
    select.value = "show-cli";
    await select.dispatch("change");
    await flush();

    expect(overrides).toEqual([["s2", "show-cli"]]);
    expect(elements.get("agent-dock-identity")!.textContent).toBe(
      "Show-style CLI 17.9 · detected by banner",
    );
    expect(elements.get("agent-dock-extra-identities")!.children[0].children[0].textContent).toContain(
      "Show-style CLI 17.9 · detected by banner",
    );
  });

  it("attaches all sessions as a snapshot; a later tab does not silently join", async () => {
    const elements = installAgentDom();
    const attached: string[][] = [];
    let open: AgentDockAttachment[] = [edgeOne, edgeTwo];
    let active: AgentDockAttachment = edgeOne;
    let threadFor: AgentThreadView | null = null;
    const handle = bindAgentDock(
      testDeps({
        activeSession: () => active,
        openSessions: () => open,
        attachSessions: async (sessions) => {
          attached.push(sessions.map((session) => session.id));
          threadFor = threadView("thread-s1-s2", sessions);
          return threadFor;
        },
        threadForSession: async (sessionId) =>
          threadFor && threadFor.sessions.some((session) => session.id === sessionId)
            ? threadFor
            : null,
      }),
    );
    await handle.refreshStatus();
    await elements.get("agent-dock-attach-all")!.dispatch("click");
    await flush();
    expect(attached).toEqual([["s1", "s2"]]);

    open = [edgeOne, edgeTwo, edgeThree];
    active = edgeThree;
    await handle.tabChanged();
    await flush();
    expect(attached).toEqual([["s1", "s2"]]);
    expect(elements.get("agent-dock-chip")!.textContent).toBe("No session attached");
    expect(elements.get("agent-dock-messages")!.children).toHaveLength(0);
  });

  it("switches active tabs into their mounted threads without starting new conversations and restores history", async () => {
    const elements = installAgentDom();
    const harness = chatHarness();
    const conversations: string[] = [];
    let active: AgentDockAttachment | null = edgeOne;
    const mounted = new Map<string, AgentThreadView>([
      ["s1", threadView("thread-s1", [edgeOne])],
      ["s2", threadView("thread-s2", [edgeTwo])],
    ]);
    const handle = bindAgentDock(
      testDeps({
        chat: harness.chat,
        activeSession: () => active,
        threadForSession: async (sessionId) => mounted.get(sessionId) ?? null,
        newConversation: async (threadId) => {
          conversations.push(threadId);
        },
      }),
    );
    await handle.refreshStatus();
    const messages = elements.get("agent-dock-messages")!;
    const chip = elements.get("agent-dock-chip")!;

    handle.tabChanged();
    await flush();
    expect(chip.textContent).toBe("Attached to edge-1 · SSH");

    elements.get("agent-dock-input")!.value = "hello tab one";
    await elements.get("agent-dock-form")!.dispatch("submit");
    await flush();
    const turn = harness.turns[0];
    expect(turn.threadId).toBe("thread-s1");
    turn.onEvent({ type: "turnComplete", cancelled: false });
    turn.resolve();
    await flush();
    expect(messages.children.map((node) => node.textContent)).toEqual(["hello tab one"]);

    active = edgeTwo;
    handle.tabChanged();
    await flush();
    expect(chip.textContent).toBe("Attached to edge-2 · SSH");
    expect(messages.children).toHaveLength(0);

    active = edgeOne;
    handle.tabChanged();
    await flush();
    expect(chip.textContent).toBe("Attached to edge-1 · SSH");
    expect(messages.children.map((node) => node.textContent)).toEqual(["hello tab one"]);
    expect(conversations).toEqual([]);
  });

  it("resumes an existing thread returned by attachSessions without clearing its history", async () => {
    const elements = installAgentDom();
    const harness = chatHarness();
    const attached: string[][] = [];
    let active: AgentDockAttachment = edgeOne;
    let attaches = 0;
    const handle = bindAgentDock(
      testDeps({
        chat: harness.chat,
        activeSession: () => active,
        attachSessions: async (sessions) => {
          attaches += 1;
          attached.push(sessions.map((session) => session.id));
          return attaches === 1
            ? threadView("shared-thread", [edgeOne])
            : threadView("shared-thread", [edgeOne, edgeTwo]);
        },
      }),
    );
    const turn = await startTurn(elements, harness, handle, "keep me");
    expect(turn.threadId).toBe("shared-thread");
    turn.onEvent({ type: "turnComplete", cancelled: false });
    turn.resolve();
    await flush();
    const messages = elements.get("agent-dock-messages")!;
    expect(messages.children.map((node) => node.textContent)).toEqual(["keep me"]);

    active = edgeTwo;
    await elements.get("agent-dock-attach")!.dispatch("click");
    await flush();
    expect(attached).toEqual([["s1"], ["s2"]]);
    expect(elements.get("agent-dock-chip")!.textContent).toBe(
      "Attached to 2 sessions: edge-1, edge-2",
    );
    expect(messages.children.map((node) => node.textContent)).toEqual(["keep me"]);
  });

  it("keeps background thread events in its cached nodes and shows them when switching back", async () => {
    const elements = installAgentDom();
    const harness = chatHarness();
    let active: AgentDockAttachment | null = edgeOne;
    const mounted = new Map<string, AgentThreadView>([
      ["s1", threadView("thread-s1", [edgeOne])],
      ["s2", threadView("thread-s2", [edgeTwo])],
    ]);
    const handle = bindAgentDock(
      testDeps({
        chat: harness.chat,
        activeSession: () => active,
        threadForSession: async (sessionId) => mounted.get(sessionId) ?? null,
      }),
    );
    await handle.refreshStatus();
    const messages = elements.get("agent-dock-messages")!;

    handle.tabChanged();
    await flush();
    elements.get("agent-dock-input")!.value = "background task";
    await elements.get("agent-dock-form")!.dispatch("submit");
    await flush();
    const turn = harness.turns[0];
    expect(turn.threadId).toBe("thread-s1");
    turn.onEvent({ type: "text", text: "partial reply" });
    expect(messages.children).toHaveLength(2);

    active = edgeTwo;
    handle.tabChanged();
    await flush();
    expect(messages.children).toHaveLength(0);

    turn.onEvent({ type: "text", text: "background reply" });
    expect(messages.children).toHaveLength(0);
    expect(elements.get("agent-dock-send")!.disabled).toBe(false);

    active = edgeOne;
    handle.tabChanged();
    await flush();
    expect(elements.get("agent-dock-send")!.disabled).toBe(true);
    expect(elements.get("agent-dock-stop")!.hidden).toBe(false);
    expect(messages.children.map((node) => node.innerHTML || node.textContent)).toEqual([
      "background task",
      "<p>partial reply</p>",
      "<p>background reply</p>",
    ]);

    turn.onEvent({ type: "turnComplete", cancelled: false });
    turn.resolve();
    await flush();
    expect(elements.get("agent-dock-send")!.disabled).toBe(false);
    expect(elements.get("agent-dock-stop")!.hidden).toBe(true);
  });

  it("clears only the current thread on New conversation and preserves other threads, attachment, and MCP cards", async () => {
    const elements = installAgentDom();
    const harness = chatHarness();
    let active: AgentDockAttachment | null = edgeOne;
    const conversations: string[] = [];
    const mounted = new Map<string, AgentThreadView>([
      ["s1", threadView("thread-s1", [edgeOne])],
      ["s2", threadView("thread-s2", [edgeTwo])],
    ]);
    const handle = bindAgentDock(
      testDeps({
        chat: harness.chat,
        activeSession: () => active,
        threadForSession: async (sessionId) => mounted.get(sessionId) ?? null,
        newConversation: async (threadId) => {
          conversations.push(threadId);
        },
      }),
    );
    await handle.refreshStatus();
    const messages = elements.get("agent-dock-messages")!;

    handle.tabChanged();
    await flush();
    elements.get("agent-dock-input")!.value = "first thread";
    await elements.get("agent-dock-form")!.dispatch("submit");
    await flush();
    const firstTurn = harness.turns[0];
    firstTurn.onEvent({ type: "turnComplete", cancelled: false });
    firstTurn.resolve();
    await flush();

    active = edgeTwo;
    handle.tabChanged();
    await flush();
    elements.get("agent-dock-input")!.value = "second thread";
    await elements.get("agent-dock-form")!.dispatch("submit");
    await flush();
    const secondTurn = harness.turns[1];
    secondTurn.onEvent({ type: "turnComplete", cancelled: false });
    secondTurn.resolve();
    await flush();

    active = edgeOne;
    handle.tabChanged();
    await flush();
    handle.mcpApprovalRequested(mcpInfo());
    const mcpCard = messages.children.at(-1)!;

    await elements.get("agent-dock-new")!.dispatch("click");
    await flush();

    expect(conversations).toEqual(["thread-s1"]);
    expect(elements.get("agent-dock-notice")!.textContent).toBe("New conversation.");
    expect(elements.get("agent-dock-chip")!.textContent).toBe("Attached to edge-1 · SSH");
    expect(messages.children).toHaveLength(1);
    expect(messages.children[0]).toBe(mcpCard);

    active = edgeTwo;
    handle.tabChanged();
    await flush();
    expect(messages.children.includes(mcpCard)).toBe(true);
    expect(messages.children[0].textContent).toBe("second thread");
  });

  it("cancels and invalidates a busy current thread when starting a new conversation", async () => {
    const elements = installAgentDom();
    const harness = chatHarness();
    const cancelled: string[] = [];
    const conversations: string[] = [];
    const handle = bindAgentDock(
      testDeps({
        chat: harness.chat,
        cancel: async (threadId) => {
          cancelled.push(threadId);
        },
        newConversation: async (threadId) => {
          conversations.push(threadId);
        },
      }),
    );
    const turn = await startTurn(elements, harness, handle, "working");
    const messages = elements.get("agent-dock-messages")!;
    expect(messages.children).toHaveLength(1);

    await elements.get("agent-dock-new")!.dispatch("click");
    await flush();
    expect(cancelled).toEqual(["thread-s1"]);
    expect(conversations).toEqual(["thread-s1"]);
    expect(messages.children).toHaveLength(0);
    expect(elements.get("agent-dock-send")!.disabled).toBe(false);
    expect(elements.get("agent-dock-stop")!.hidden).toBe(true);

    turn.onEvent({ type: "text", text: "late reply" });
    expect(messages.children).toHaveLength(0);
    turn.resolve();
    await flush();
  });

  it("shows newConversation errors when starting a new conversation", async () => {
    const elements = installAgentDom();
    const handle = bindAgentDock(
      testDeps({
        newConversation: async () => {
          throw "Conversation could not start.";
        },
      }),
    );
    await handle.refreshStatus();
    await elements.get("agent-dock-attach")!.dispatch("click");
    await flush();
    await elements.get("agent-dock-new")!.dispatch("click");
    await flush();
    expect(elements.get("agent-dock-notice")!.textContent).toBe(
      "Conversation could not start.",
    );
    expect(elements.get("agent-dock-notice")!.hidden).toBe(false);
    expect(elements.get("agent-dock-chip")!.textContent).toBe("Attached to edge-1 · SSH");
  });

  it("shows attachSessions errors when attaching", async () => {
    const elements = installAgentDom();
    bindAgentDock(
      testDeps({
        attachSessions: async () => {
          throw "Attach failed.";
        },
      }),
    );
    await elements.get("agent-dock-attach")!.dispatch("click");
    await flush();
    expect(elements.get("agent-dock-notice")!.textContent).toBe("Attach failed.");
    expect(elements.get("agent-dock-notice")!.hidden).toBe(false);
    expect(elements.get("agent-dock-chip")!.textContent).toBe("No session attached");
  });

  it("notifies the backend when a session ends and ignores rejected notifications", async () => {
    const elements = installAgentDom();
    const ended: string[] = [];
    const handle = bindAgentDock(
      testDeps({
        sessionEnded: async (sessionId) => {
          ended.push(sessionId);
          throw "backend unavailable";
        },
      }),
    );
    await handle.refreshStatus();
    await elements.get("agent-dock-attach")!.dispatch("click");
    await flush();
    handle.sessionEnded("s1");
    await flush();
    expect(ended).toEqual(["s1"]);
  });

  it("clears the thread when its last session ends", async () => {
    const elements = installAgentDom();
    const handle = bindAgentDock(testDeps());
    await handle.refreshStatus();
    await elements.get("agent-dock-attach")!.dispatch("click");
    await flush();
    const chip = elements.get("agent-dock-chip")!;
    expect(chip.textContent).toBe("Attached to edge-1 · SSH");

    handle.sessionEnded("other");
    expect(chip.textContent).toBe("Attached to edge-1 · SSH");

    handle.sessionEnded("s1");
    expect(chip.textContent).toBe("No session attached");
    expect(elements.get("agent-dock-notice")!.textContent).toBe(
      "The attached session ended. Attach to an active SSH tab to continue.",
    );
    expect(elements.get("agent-dock-notice")!.hidden).toBe(false);
    expect(elements.get("agent-dock-send")!.disabled).toBe(false);
    expect(elements.get("agent-dock-input")!.disabled).toBe(false);
    expect(elements.get("agent-dock-stop")!.hidden).toBe(true);
    expect(elements.get("agent-dock-identity-row")!.hidden).toBe(true);
    expect(elements.get("agent-dock-extra-identities")!.hidden).toBe(true);
    expect(elements.get("agent-dock-platform")!.disabled).toBe(true);
  });

  it("keeps a multi-session thread when one session ends and disables only its approval buttons", async () => {
    const elements = installAgentDom();
    const harness = chatHarness();
    const approvals: Array<[string, ApprovalDecision]> = [];
    const handle = bindAgentDock(
      testDeps({
        chat: harness.chat,
        attachSessions: async (sessions) => threadView("thread-s1-s2", sessions),
        approve: async (requestId, decision) => {
          approvals.push([requestId, decision]);
        },
      }),
    );
    await handle.refreshStatus();
    await elements.get("agent-dock-attach-all")!.dispatch("click");
    await flush();
    const messages = elements.get("agent-dock-messages")!;
    const turn = await startTurn(elements, harness, handle);
    turn.onEvent({
      type: "toolStart",
      id: "t1",
      tool: "run_command",
      summary: '{"command":"ls"}',
    });
    turn.onEvent(approvalEvent({ id: "a1", callId: "t1", command: "ls", sessionId: "s1", sessionName: "edge-1" }));
    const firstCard = messages.children.at(-1)!;
    turn.onEvent(approvalEvent({ id: "a2", callId: "t1", command: "ls", sessionId: "s2", sessionName: "edge-2" }));
    const secondCard = messages.children.at(-1)!;
    const firstButtons = firstCard.children[8].children;
    const secondButtons = secondCard.children[8].children;
    expect(firstCard.children[2].textContent).toBe("Session: edge-1");
    expect(secondCard.children[2].textContent).toBe("Session: edge-2");

    handle.sessionEnded("s1");

    expect(elements.get("agent-dock-chip")!.textContent).toBe("Attached to edge-2 · SSH");
    expect(elements.get("agent-dock-notice")!.textContent).toBe(
      "edge-1 ended. Still attached to edge-2.",
    );
    expect(messages.children.includes(firstCard)).toBe(true);
    for (const button of firstButtons) expect(button.disabled).toBe(true);
    for (const button of secondButtons) expect(button.disabled).toBe(false);

    await firstButtons[0].dispatch("click");
    await flush();
    expect(approvals).toEqual([]);

    await secondButtons[0].dispatch("click");
    await flush();
    expect(approvals).toEqual([["a2", "once"]]);
    turn.resolve();
    await flush();
  });

  it("shows an approval card with the exact command, event session name, and buttons", async () => {
    const elements = installAgentDom();
    const harness = chatHarness();
    const handle = bindAgentDock(testDeps({ chat: harness.chat }));
    const turn = await startTurn(elements, harness, handle);
    const messages = elements.get("agent-dock-messages")!;

    turn.onEvent({
      type: "toolStart",
      id: "t1",
      tool: "run_command",
      summary: '{"command":"rm -rf /tmp/x"}',
    });
    const toolCard = messages.children.at(-1)!;
    const command = "rm -rf /tmp/x && echo 'done'";
    turn.onEvent(approvalEvent({ id: "a1", callId: "t1", command, sessionId: "s1", sessionName: "edge-1" }));

    expect(toolCard.children[0].children[2].textContent).toBe("Awaiting approval");
    const card = messages.children.at(-1)!;
    expect(card.className).toBe("agent-approval-card");
    expect(card.dataset.approvalId).toBe("a1");
    expect(card.children[0].className).toBe("agent-approval-title");
    expect(card.children[0].textContent).toBe("Approval required");
    expect(card.children[1].className).toBe("agent-approval-command");
    expect(card.children[1].tagOrId).toBe("pre");
    expect(card.children[1].textContent).toBe(command);
    expect(card.children[2].className).toBe("agent-approval-device");
    expect(card.children[2].textContent).toBe("Session: edge-1");
    expect(card.children[3].textContent).toBe("Source: AI Agent");
    expect(card.children[4].textContent).toBe("Category: ask-rule");
    expect(card.children[5].textContent).toBe("Rule: set *");
    expect(card.children[6].textContent).toBe('Reason: Matches the ask rule "set *".');
    expect(card.children[7].textContent).toBe(
      `Expires: ${new Date(1_700_000_120_000).toISOString()}`,
    );
    const actions = card.children[8];
    expect(actions.children).toHaveLength(6);
    expect(actions.children[0].className).toBe("button small primary");
    expect(actions.children[0].textContent).toBe("Run once");
    expect(actions.children[1].className).toBe("button small secondary");
    expect(actions.children[1].textContent).toBe("Allow for this task");
    expect(actions.children[2].textContent).toBe("Allow for this conversation");
    expect(actions.children[3].textContent).toBe("Allow for 15 minutes");
    expect(actions.children[4].textContent).toBe("Allow for this session");
    expect(actions.children[5].className).toBe("button small danger");
    expect(actions.children[5].textContent).toBe("Deny");
    expect(messages.scrollTop).toBe(messages.scrollHeight);
  });

  it("renders only once and deny buttons for usage and sensitive-preview approvals", async () => {
    for (const category of ["usage", "sensitive-output"]) {
      const elements = installAgentDom();
      const harness = chatHarness();
      const handle = bindAgentDock(testDeps({ chat: harness.chat }));
      const turn = await startTurn(elements, harness, handle);
      const messages = elements.get("agent-dock-messages")!;
      const all: ApprovalDecision[] = ["once", "task", "conversation", "15min", "session", "deny"];
      turn.onEvent(
        approvalEvent({
          id: "a1",
          callId: "usage",
          category,
          command: "Current usage summary",
          choices: all,
        }),
      );
      const card = messages.children.at(-1)!;
      expect(card.className).toBe("agent-approval-card");
      expect(card.children[4].textContent).toBe(`Category: ${category}`);
      const actions = card.children[8];
      expect(actions.children.map((button) => button.textContent)).toEqual(["Run once", "Deny"]);
      expect(actions.children.map((button) => button.dataset.decision)).toEqual(["once", "deny"]);
      turn.resolve();
      await flush();
    }
  });

  it("uses the approval event's sessionName for a second attached session", async () => {
    const elements = installAgentDom();
    const harness = chatHarness();
    const handle = bindAgentDock(
      testDeps({
        chat: harness.chat,
        attachSessions: async (sessions) => threadView("thread-s1-s2", sessions),
      }),
    );
    await handle.refreshStatus();
    await elements.get("agent-dock-attach-all")!.dispatch("click");
    await flush();
    const messages = elements.get("agent-dock-messages")!;
    const turn = await startTurn(elements, harness, handle);
    turn.onEvent({
      type: "toolStart",
      id: "t1",
      tool: "run_command",
      summary: '{"command":"ls"}',
    });
    turn.onEvent(approvalEvent({ id: "a2", callId: "t1", command: "ls", sessionId: "s2", sessionName: "edge-2" }));
    const card = messages.children.at(-1)!;
    expect(card.children[2].textContent).toBe("Session: edge-2");
    turn.resolve();
    await flush();
  });

  it("renders one approval card per multi-session approval request and approves them separately", async () => {
    const elements = installAgentDom();
    const harness = chatHarness();
    const approvals: Array<[string, ApprovalDecision]> = [];
    const handle = bindAgentDock(
      testDeps({
        chat: harness.chat,
        attachSessions: async (sessions) => threadView("thread-s1-s2", sessions),
        approve: async (requestId, decision) => {
          approvals.push([requestId, decision]);
        },
      }),
    );
    await handle.refreshStatus();
    await elements.get("agent-dock-attach-all")!.dispatch("click");
    await flush();
    const messages = elements.get("agent-dock-messages")!;
    const turn = await startTurn(elements, harness, handle);
    turn.onEvent({
      type: "toolStart",
      id: "t1",
      tool: "run_command",
      summary: '{"command":"uptime"}',
    });
    turn.onEvent(approvalEvent({ id: "a1", callId: "t1", command: "uptime", sessionId: "s1", sessionName: "edge-1" }));
    turn.onEvent(approvalEvent({ id: "a2", callId: "t1", command: "uptime", sessionId: "s2", sessionName: "edge-2" }));
    const cards = messages.children.filter((node) => node.className === "agent-approval-card");
    expect(cards).toHaveLength(2);
    expect(cards[0].children[2].textContent).toBe("Session: edge-1");
    expect(cards[1].children[2].textContent).toBe("Session: edge-2");

    await cards[0].children[8].children[5].dispatch("click");
    await flush();
    expect(approvals).toEqual([["a1", "deny"]]);
    for (const button of cards[0].children[8].children) expect(button.disabled).toBe(true);
    for (const button of cards[1].children[8].children) expect(button.disabled).toBe(false);

    await cards[1].children[8].children[0].dispatch("click");
    await flush();
    expect(approvals).toEqual([
      ["a1", "deny"],
      ["a2", "once"],
    ]);
    turn.resolve();
    await flush();
  });

  it("sends each approval decision, disables the buttons, and updates the tool card", async () => {
    const cases: Array<{ index: number; decision: ApprovalDecision; state: string }> = [
      { index: 0, decision: "once", state: "Approved…" },
      { index: 1, decision: "task", state: "Approved…" },
      { index: 2, decision: "conversation", state: "Approved…" },
      { index: 3, decision: "15min", state: "Approved…" },
      { index: 4, decision: "session", state: "Approved…" },
      { index: 5, decision: "deny", state: "Denied" },
    ];
    for (const { index, decision, state } of cases) {
      const elements = installAgentDom();
      const harness = chatHarness();
      const approvals: Array<[string, ApprovalDecision]> = [];
      const handle = bindAgentDock(
        testDeps({
          chat: harness.chat,
          approve: async (requestId, choice) => {
            approvals.push([requestId, choice]);
          },
        }),
      );
      const turn = await startTurn(elements, harness, handle);
      const messages = elements.get("agent-dock-messages")!;
      turn.onEvent({
        type: "toolStart",
        id: "t1",
        tool: "run_command",
        summary: '{"command":"ls"}',
      });
      const toolCard = messages.children.at(-1)!;
      turn.onEvent(approvalEvent({ id: "a1", callId: "t1", command: "ls" }));
      const card = messages.children.at(-1)!;
      const buttons = card.children[8].children;

      await buttons[index].dispatch("click");
      await flush();

      expect(approvals).toEqual([["a1", decision]]);
      for (const button of buttons) expect(button.disabled).toBe(true);
      expect(toolCard.children[0].children[2].textContent).toBe(state);
    }
  });

  it("shows a notice and re-enables the buttons when approval is rejected", async () => {
    const elements = installAgentDom();
    const harness = chatHarness();
    const handle = bindAgentDock(
      testDeps({
        chat: harness.chat,
        approve: async () => {
          throw "Request is no longer waiting.";
        },
      }),
    );
    const turn = await startTurn(elements, harness, handle);
    const messages = elements.get("agent-dock-messages")!;
    turn.onEvent({
      type: "toolStart",
      id: "t1",
      tool: "run_command",
      summary: '{"command":"ls"}',
    });
    const toolCard = messages.children.at(-1)!;
    turn.onEvent(approvalEvent({ id: "a1", callId: "t1", command: "ls" }));
    const card = messages.children.at(-1)!;
    const buttons = card.children[8].children;

    await buttons[0].dispatch("click");
    await flush();

    expect(elements.get("agent-dock-notice")!.textContent).toBe("Request is no longer waiting.");
    expect(elements.get("agent-dock-notice")!.hidden).toBe(false);
    for (const button of buttons) expect(button.disabled).toBe(false);
    expect(messages.children.includes(card)).toBe(true);
    expect(toolCard.children[0].children[2].textContent).toBe("Awaiting approval");
  });

  it("removes the approval card on ToolEnd and applies the final tool status", async () => {
    const elements = installAgentDom();
    const harness = chatHarness();
    const handle = bindAgentDock(testDeps({ chat: harness.chat }));
    const turn = await startTurn(elements, harness, handle);
    const messages = elements.get("agent-dock-messages")!;
    turn.onEvent({
      type: "toolStart",
      id: "t1",
      tool: "run_command",
      summary: '{"command":"ls"}',
    });
    const toolCard = messages.children.at(-1)!;
    turn.onEvent(approvalEvent({ id: "a1", callId: "t1", command: "ls" }));
    const card = messages.children.at(-1)!;

    turn.onEvent({ type: "toolEnd", id: "t1", status: "denied", output: null });

    expect(messages.children.includes(card)).toBe(false);
    expect(toolCard.children[0].children[2].textContent).toBe("Denied");

    turn.onEvent({ type: "turnComplete", cancelled: false });
    turn.resolve();
    await flush();
  });

  it("removes pending approval cards on turnComplete and cancel still stops the turn", async () => {
    const elements = installAgentDom();
    const harness = chatHarness();
    const cancelled: string[] = [];
    const handle = bindAgentDock(
      testDeps({
        chat: harness.chat,
        cancel: async (threadId) => {
          cancelled.push(threadId);
        },
      }),
    );
    const turn = await startTurn(elements, harness, handle);
    const messages = elements.get("agent-dock-messages")!;
    turn.onEvent({
      type: "toolStart",
      id: "t1",
      tool: "run_command",
      summary: '{"command":"ls"}',
    });
    turn.onEvent(approvalEvent({ id: "a1", callId: "t1", command: "ls" }));
    const card = messages.children.at(-1)!;

    await elements.get("agent-dock-stop")!.dispatch("click");
    await flush();
    expect(cancelled).toEqual(["thread-s1"]);

    turn.onEvent({ type: "turnComplete", cancelled: true });
    expect(messages.children.includes(card)).toBe(false);
    expect(messages.children.at(-1)?.className).toBe("agent-note");
    expect(messages.children.at(-1)?.textContent).toBe("Stopped.");
    turn.resolve();
    await flush();
  });

  it("keeps a background thread's approval card and allows approving after switching back", async () => {
    const elements = installAgentDom();
    const harness = chatHarness();
    const approvals: Array<[string, ApprovalDecision]> = [];
    let active: AgentDockAttachment | null = edgeOne;
    const mounted = new Map<string, AgentThreadView>([
      ["s1", threadView("thread-s1", [edgeOne])],
      ["s2", threadView("thread-s2", [edgeTwo])],
    ]);
    const handle = bindAgentDock(
      testDeps({
        chat: harness.chat,
        activeSession: () => active,
        threadForSession: async (sessionId) => mounted.get(sessionId) ?? null,
        approve: async (requestId, decision) => {
          approvals.push([requestId, decision]);
        },
      }),
    );
    await handle.refreshStatus();
    const messages = elements.get("agent-dock-messages")!;
    handle.tabChanged();
    await flush();
    elements.get("agent-dock-input")!.value = "check";
    await elements.get("agent-dock-form")!.dispatch("submit");
    await flush();
    const turn = harness.turns[0];
    turn.onEvent({
      type: "toolStart",
      id: "t1",
      tool: "run_command",
      summary: '{"command":"ls"}',
    });
    turn.onEvent(approvalEvent({ id: "a1", callId: "t1", command: "ls" }));
    const card = messages.children.at(-1)!;

    active = edgeTwo;
    handle.tabChanged();
    await flush();
    expect(messages.children).toHaveLength(0);
    expect(elements.get("agent-dock-send")!.disabled).toBe(false);

    active = edgeOne;
    handle.tabChanged();
    await flush();
    expect(messages.children.includes(card)).toBe(true);
    const buttons = card.children[8].children;
    await buttons[1].dispatch("click");
    await flush();
    expect(approvals).toEqual([["a1", "task"]]);
    turn.resolve();
    await flush();
  });

  it("shows a pre-flight chat rejection as a notice and clears busy", async () => {
    const elements = installAgentDom();
    const handle = bindAgentDock(
      testDeps({
        chat: async () => {
          throw "Add and activate a model provider in Settings → AI Agent.";
        },
      }),
    );
    await handle.refreshStatus();
    await elements.get("agent-dock-attach")!.dispatch("click");
    await flush();

    elements.get("agent-dock-input")!.value = "hello";
    await elements.get("agent-dock-form")!.dispatch("submit");
    await flush();

    expect(elements.get("agent-dock-notice")!.textContent).toBe(
      "Add and activate a model provider in Settings → AI Agent.",
    );
    expect(elements.get("agent-dock-notice")!.hidden).toBe(false);
    expect(elements.get("agent-dock-send")!.disabled).toBe(false);
    expect(elements.get("agent-dock-input")!.disabled).toBe(false);
    expect(elements.get("agent-dock-stop")!.hidden).toBe(true);
    const messages = elements.get("agent-dock-messages")!;
    expect(messages.children).toHaveLength(1);
    expect(messages.children[0].className).toBe("agent-message user");
  });

  it("reports a status failure as a notice and keeps the composer disabled", async () => {
    const elements = installAgentDom();
    const handle = bindAgentDock(
      testDeps({
        status: async () => {
          throw "Status is unavailable.";
        },
      }),
    );
    await handle.refreshStatus();
    expect(elements.get("agent-dock-notice")!.textContent).toBe("Status is unavailable.");
    expect(elements.get("agent-dock-notice")!.hidden).toBe(false);
    expect(elements.get("agent-dock-send")!.disabled).toBe(true);
    expect(elements.get("agent-dock-input")!.disabled).toBe(true);
  });

  it("loads the device identity on attach and renders the label and select value", async () => {
    const elements = installAgentDom();
    const requested: string[] = [];
    const handle = bindAgentDock(
      testDeps({
        deviceIdentity: async (sessionId) => {
          requested.push(sessionId);
          return showIdentity();
        },
      }),
    );
    await handle.refreshStatus();
    expect(elements.get("agent-dock-identity")!.textContent).toBe("Platform: unknown");
    expect(elements.get("agent-dock-platform")!.disabled).toBe(true);

    await elements.get("agent-dock-attach")!.dispatch("click");
    await flush();

    expect(requested).toEqual(["s1"]);
    expect(elements.get("agent-dock-identity")!.textContent).toBe(
      "Show-style CLI 17.9 · detected by banner",
    );
    expect(elements.get("agent-dock-platform")!.value).toBe("show-cli");
    expect(elements.get("agent-dock-platform")!.disabled).toBe(false);
  });

  it("applies platform overrides and sends null when auto is chosen", async () => {
    const elements = installAgentDom();
    const overrides: Array<[string, string | null]> = [];
    const handle = bindAgentDock(
      testDeps({
        deviceIdentity: async () => showIdentity(),
        setPlatformOverride: async (sessionId, platform) => {
          overrides.push([sessionId, platform]);
          if (platform === "shell") return shellIdentity();
          return unknownIdentity();
        },
      }),
    );
    await handle.refreshStatus();
    await elements.get("agent-dock-attach")!.dispatch("click");
    await flush();

    const select = elements.get("agent-dock-platform")!;
    select.value = "shell";
    await select.dispatch("change");
    await flush();

    expect(overrides).toEqual([["s1", "shell"]]);
    expect(elements.get("agent-dock-identity")!.textContent).toBe("Shell · set manually");
    expect(select.value).toBe("shell");

    select.value = "";
    await select.dispatch("change");
    await flush();

    expect(overrides).toEqual([
      ["s1", "shell"],
      ["s1", null],
    ]);
    expect(elements.get("agent-dock-identity")!.textContent).toBe("Platform: unknown");
    expect(select.value).toBe("");
  });

  it("shows a notice and restores the select value when an override is rejected", async () => {
    const ignored: Array<[string, string | null]> = [];
    const elements = installAgentDom();
    const handle = bindAgentDock(
      testDeps({
        deviceIdentity: async () => showIdentity(),
        setPlatformOverride: async (sessionId, platform) => {
          ignored.push([sessionId, platform]);
          throw "Override rejected.";
        },
      }),
    );
    await handle.refreshStatus();
    await elements.get("agent-dock-attach")!.dispatch("click");
    await flush();

    const select = elements.get("agent-dock-platform")!;
    expect(select.value).toBe("show-cli");
    select.value = "shell";
    await select.dispatch("change");
    await flush();

    expect(elements.get("agent-dock-notice")!.textContent).toBe("Override rejected.");
    expect(elements.get("agent-dock-notice")!.hidden).toBe(false);
    expect(select.value).toBe("show-cli");
    expect(elements.get("agent-dock-identity")!.textContent).toBe(
      "Show-style CLI 17.9 · detected by banner",
    );
  });

  it("refreshes the identity after turnComplete when a probe found the platform", async () => {
    const elements = installAgentDom();
    const harness = chatHarness();
    let current: AgentDeviceIdentity = unknownIdentity();
    const handle = bindAgentDock(
      testDeps({
        chat: harness.chat,
        deviceIdentity: async () => current,
      }),
    );
    const turn = await startTurn(elements, harness, handle);
    await flush();
    expect(elements.get("agent-dock-identity")!.textContent).toBe("Platform: unknown");

    current = { platform: "display-cli", version: "9.2", confidence: "high", method: "probe" };
    turn.onEvent({ type: "turnComplete", cancelled: false });
    await flush();

    expect(elements.get("agent-dock-identity")!.textContent).toBe(
      "Display-style CLI 9.2 · confirmed by probe",
    );
    expect(elements.get("agent-dock-platform")!.value).toBe("display-cli");
    turn.resolve();
    await flush();
  });

  it("ignores a stale earlier identity response when attaching to another tab", async () => {
    const elements = installAgentDom();
    let active: AgentDockAttachment | null = edgeOne;
    let resolveFirst: ((value: AgentDeviceIdentity) => void) | null = null;
    const handle = bindAgentDock(
      testDeps({
        activeSession: () => active,
        deviceIdentity: (sessionId) => {
          if (sessionId === "s1") {
            return new Promise<AgentDeviceIdentity>((resolve) => {
              resolveFirst = resolve;
            });
          }
          return Promise.resolve(shellIdentity());
        },
      }),
    );
    await handle.refreshStatus();
    await elements.get("agent-dock-attach")!.dispatch("click");
    await flush();
    expect(resolveFirst).not.toBeNull();

    active = edgeTwo;
    await elements.get("agent-dock-attach")!.dispatch("click");
    await flush();
    expect(elements.get("agent-dock-identity")!.textContent).toBe("Shell · set manually");
    expect(elements.get("agent-dock-platform")!.value).toBe("shell");

    resolveFirst!(showIdentity());
    await flush();
    expect(elements.get("agent-dock-identity")!.textContent).toBe("Shell · set manually");
    expect(elements.get("agent-dock-platform")!.value).toBe("shell");
  });

  it("shows a notice and skips chat when no SSH session is active even with no attached thread", async () => {
    const elements = installAgentDom();
    const handle = bindAgentDock(
      testDeps({
        activeSession: () => null,
      }),
    );
    await handle.refreshStatus();
    expect(elements.get("agent-dock-identity-row")!.hidden).toBe(true);
    expect(elements.get("agent-dock-extra-identities")!.hidden).toBe(true);
    elements.get("agent-dock-input")!.value = "hello";
    await elements.get("agent-dock-form")!.dispatch("submit");
    await flush();
    expect(elements.get("agent-dock-notice")!.textContent).toBe(
      "Open an SSH session in the active tab to attach the agent.",
    );
  });

  it("appends an MCP approval card with the title, exact command, session name, and buttons", () => {
    const elements = installAgentDom();
    const handle = bindAgentDock(testDeps());
    const messages = elements.get("agent-dock-messages")!;
    const command = "rm -rf /tmp/x && echo 'done'";

    handle.mcpApprovalRequested(mcpInfo({ command }));

    const card = messages.children.at(-1)!;
    expect(card.className).toBe("agent-approval-card");
    expect(card.dataset.approvalId).toBe("m1");
    expect(card.children[0].className).toBe("agent-approval-title");
    expect(card.children[0].textContent).toBe("Approval required (MCP client)");
    expect(card.children[1].className).toBe("agent-approval-command");
    expect(card.children[1].tagOrId).toBe("pre");
    expect(card.children[1].textContent).toBe(command);
    expect(card.children[2].className).toBe("agent-approval-device");
    expect(card.children[2].textContent).toBe("Session: edge-9");
    expect(card.children[3].className).toBe("agent-approval-source");
    expect(card.children[3].textContent).toBe("Source: MCP client");
    expect(card.children[4].className).toBe("agent-approval-category");
    expect(card.children[4].textContent).toBe("Category: ask-rule");
    expect(card.children[5].className).toBe("agent-approval-rule");
    expect(card.children[5].textContent).toBe("Rule: set *");
    expect(card.children[6].className).toBe("agent-approval-reason");
    expect(card.children[6].textContent).toBe('Reason: Matches the ask rule "set *".');
    expect(card.children[7].className).toBe("agent-approval-expiry");
    expect(card.children[7].textContent).toContain("Expires: ");
    expect(card.children[8].className).toBe("agent-approval-state");
    expect(card.children[8].hidden).toBe(true);
    const actions = card.children[9];
    expect(actions.className).toBe("agent-approval-actions");
    expect(actions.children).toHaveLength(3);
    expect(actions.children[0].className).toBe("button small primary");
    expect(actions.children[0].textContent).toBe("Run once");
    expect(actions.children[1].className).toBe("button small secondary");
    expect(actions.children[1].textContent).toBe("Allow for 15 minutes");
    expect(actions.children[2].className).toBe("button small danger");
    expect(actions.children[2].textContent).toBe("Deny");
    expect(messages.scrollTop).toBe(messages.scrollHeight);
  });

  it("renders only once and deny buttons for MCP sensitive-preview and connection approvals", () => {
    for (const category of ["sensitive-output", "connection_list", "connection_open", "connection_close", "connection_reconnect"]) {
      const elements = installAgentDom();
      const handle = bindAgentDock(testDeps());
      const messages = elements.get("agent-dock-messages")!;

      handle.mcpApprovalRequested(
        mcpInfo({
          category,
          choices: ["once", "15min", "deny"],
          command: "Filtered preview",
        }),
      );

      const card = messages.children.at(-1)!;
      expect(card.children[4].textContent).toBe(`Category: ${category}`);
      const actions = card.children[9];
      expect(actions.children.map((button) => button.textContent)).toEqual(["Run once", "Deny"]);
      expect(actions.children.map((button) => button.dataset.decision)).toEqual(["once", "deny"]);
    }
  });

  it("does not append a second MCP card for an id already shown", () => {
    const elements = installAgentDom();
    const handle = bindAgentDock(testDeps());
    const messages = elements.get("agent-dock-messages")!;

    handle.mcpApprovalRequested(mcpInfo());
    handle.mcpApprovalRequested(mcpInfo({ command: "other" }));

    expect(messages.children).toHaveLength(1);
    expect(messages.children[0].children[1].textContent).toBe("rm -rf /tmp/x");
  });

  it("dispatches each MCP approval decision, disables the buttons, and sets the state label", async () => {
    const cases: Array<{ index: number; decision: ApprovalDecision; state: string }> = [
      { index: 0, decision: "once", state: "Approved…" },
      { index: 1, decision: "15min", state: "Approved…" },
      { index: 2, decision: "deny", state: "Denied" },
    ];
    for (const { index, decision, state } of cases) {
      const elements = installAgentDom();
      const approvals: Array<[string, ApprovalDecision]> = [];
      const handle = bindAgentDock(
        testDeps({
          approveMcp: async (requestId, choice) => {
            approvals.push([requestId, choice]);
          },
        }),
      );
      const messages = elements.get("agent-dock-messages")!;
      handle.mcpApprovalRequested(mcpInfo());
      const card = messages.children.at(-1)!;
      const buttons = card.children[9].children;

      await buttons[index].dispatch("click");
      await flush();

      expect(approvals).toEqual([["m1", decision]]);
      for (const button of buttons) expect(button.disabled).toBe(true);
      expect(messages.children.includes(card)).toBe(true);
      expect(card.children[8].hidden).toBe(false);
      expect(card.children[8].textContent).toBe(state);
    }
  });

  it("disables the MCP approval buttons immediately while the decision is in flight", async () => {
    const elements = installAgentDom();
    let release: (() => void) | null = null;
    const handle = bindAgentDock(
      testDeps({
        approveMcp: async () => {
          await new Promise<void>((resolve) => {
            release = resolve;
          });
        },
      }),
    );
    const messages = elements.get("agent-dock-messages")!;
    handle.mcpApprovalRequested(mcpInfo());
    const card = messages.children.at(-1)!;
    const buttons = card.children[9].children;

    const click = buttons[0].dispatch("click");
    for (const button of buttons) expect(button.disabled).toBe(true);
    expect(card.children[8].hidden).toBe(true);
    release!();
    await click;
    await flush();

    for (const button of buttons) expect(button.disabled).toBe(true);
    expect(card.children[8].textContent).toBe("Approved…");
  });

  it("re-enables the MCP approval buttons and shows a notice when the decision is rejected", async () => {
    const elements = installAgentDom();
    const handle = bindAgentDock(
      testDeps({
        approveMcp: async () => {
          throw "Approval is no longer waiting.";
        },
      }),
    );
    const messages = elements.get("agent-dock-messages")!;
    handle.mcpApprovalRequested(mcpInfo());
    const card = messages.children.at(-1)!;
    const buttons = card.children[9].children;

    await buttons[0].dispatch("click");
    await flush();

    const notice = elements.get("agent-dock-notice")!;
    expect(notice.textContent).toBe("Approval is no longer waiting.");
    expect(notice.hidden).toBe(false);
    for (const button of buttons) expect(button.disabled).toBe(false);
    expect(messages.children.includes(card)).toBe(true);
    expect(card.children[8].hidden).toBe(true);
    expect(card.children[8].textContent).toBe("");
  });

  it("removes an MCP approval card when it is resolved", () => {
    const elements = installAgentDom();
    const handle = bindAgentDock(testDeps());
    const messages = elements.get("agent-dock-messages")!;

    handle.mcpApprovalRequested(mcpInfo());
    const card = messages.children.at(-1)!;
    handle.mcpApprovalResolved("other");
    expect(messages.children.includes(card)).toBe(true);

    handle.mcpApprovalResolved("m1");
    expect(messages.children.includes(card)).toBe(false);
    expect(messages.children).toHaveLength(0);
  });

  it("renders pending MCP approvals when the dock opens without duplicating shown ids", async () => {
    const elements = installAgentDom();
    const later = mcpInfo({ id: "m2", sessionName: "edge-10", command: "show version" });
    const handle = bindAgentDock(
      testDeps({
        mcpPendingApprovals: async () => [mcpInfo(), later],
      }),
    );
    const messages = elements.get("agent-dock-messages")!;

    handle.mcpApprovalRequested(mcpInfo());
    handle.open();
    await flush();

    expect(messages.children.map((card) => card.dataset.approvalId)).toEqual(["m1", "m2"]);
    expect(messages.children[1].children[2].textContent).toBe("Session: edge-10");
    expect(messages.children[1].children[1].textContent).toBe("show version");
  });

  it("ignores MCP pending approval load errors when the dock opens", async () => {
    const elements = installAgentDom();
    const handle = bindAgentDock(
      testDeps({
        mcpPendingApprovals: async () => {
          throw "Pending approvals are unavailable.";
        },
      }),
    );
    handle.open();
    await flush();

    expect(elements.get("agent-dock-messages")!.children).toHaveLength(0);
    expect(elements.get("agent-dock-notice")!.hidden).toBe(true);
  });

  it("keeps pending MCP approval cards when the conversation completes or the thread changes", async () => {
    const elements = installAgentDom();
    const harness = chatHarness();
    let active: AgentDockAttachment | null = edgeOne;
    const handle = bindAgentDock(
      testDeps({
        chat: harness.chat,
        activeSession: () => active,
        newConversation: async () => undefined,
      }),
    );
    const messages = elements.get("agent-dock-messages")!;
    handle.mcpApprovalRequested(mcpInfo());
    const mcpCard = messages.children.at(-1)!;

    const turn = await startTurn(elements, harness, handle);
    turn.onEvent({
      type: "toolStart",
      id: "t1",
      tool: "run_command",
      summary: '{"command":"ls"}',
    });
    turn.onEvent(approvalEvent({ id: "a1", callId: "t1", command: "ls" }));
    const conversationCard = messages.children.at(-1)!;
    expect(messages.children.includes(mcpCard)).toBe(true);

    turn.onEvent({ type: "turnComplete", cancelled: false });
    expect(messages.children.includes(conversationCard)).toBe(false);
    expect(messages.children.includes(mcpCard)).toBe(true);
    turn.resolve();
    await flush();

    active = edgeTwo;
    await elements.get("agent-dock-attach")!.dispatch("click");
    await flush();

    expect(elements.get("agent-dock-chip")!.textContent).toBe("Attached to edge-2 · SSH");
    expect(messages.children).toHaveLength(1);
    expect(messages.children.includes(mcpCard)).toBe(true);
  });

  it("keeps global MCP approval cards visible across tab and thread switches", async () => {
    const elements = installAgentDom();
    let active: AgentDockAttachment | null = edgeOne;
    const mounted = new Map<string, AgentThreadView>([
      ["s1", threadView("thread-s1", [edgeOne])],
      ["s2", threadView("thread-s2", [edgeTwo])],
    ]);
    const handle = bindAgentDock(
      testDeps({
        activeSession: () => active,
        threadForSession: async (sessionId) => mounted.get(sessionId) ?? null,
      }),
    );
    await handle.refreshStatus();
    const messages = elements.get("agent-dock-messages")!;
    handle.tabChanged();
    await flush();
    handle.mcpApprovalRequested(mcpInfo());
    const mcpCard = messages.children.at(-1)!;

    active = edgeTwo;
    handle.tabChanged();
    await flush();
    expect(messages.children.includes(mcpCard)).toBe(true);

    active = edgeOne;
    handle.tabChanged();
    await flush();
    expect(messages.children.includes(mcpCard)).toBe(true);
  });

  it("notifies the usage lifecycle hooks on open, close, session, provider, and turn changes", async () => {
    const elements = installAgentDom();
    const harness = chatHarness();
    const events: string[] = [];
    let active: AgentDockAttachment | null = edgeOne;
    const handle = bindAgentDock(
      testDeps({
        chat: harness.chat,
        activeSession: () => active,
        threadForSession: async () => null,
        usage: {
          opened: () => events.push("opened"),
          closed: () => events.push("closed"),
          sessionChanged: (id) => events.push(`session:${id ?? "none"}`),
          turnStarted: () => events.push("turnStarted"),
          turnEnded: () => events.push("turnEnded"),
          statusChanged: (id) => events.push(`provider:${id ?? "none"}`),
        },
      }),
    );

    handle.open();
    await flush();
    expect(events).toContain("opened");
    expect(events).toContain("provider:p1");
    expect(events).toContain("session:s1");

    handle.close();
    expect(events).toContain("closed");

    const turn = await startTurn(elements, harness, handle);
    expect(events).toContain("turnStarted");
    active = edgeTwo;
    handle.tabChanged();
    await flush();
    expect(events).toContain("session:s2");

    const endedBefore = events.filter((event) => event === "turnEnded").length;
    turn.onEvent({ type: "turnComplete", cancelled: false });
    expect(events.filter((event) => event === "turnEnded").length).toBe(endedBefore + 1);
    turn.resolve();
    await flush();
  });

  it("notifies usage hooks when a turn fails before turnComplete", async () => {
    const elements = installAgentDom();
    const events: string[] = [];
    const handle = bindAgentDock(
      testDeps({
        chat: async () => {
          throw "provider offline";
        },
        activeSession: () => edgeOne,
        usage: {
          turnStarted: () => events.push("turnStarted"),
          turnEnded: () => events.push("turnEnded"),
        },
      }),
    );
    await handle.refreshStatus();
    elements.get("agent-dock-input")!.value = "run";
    await elements.get("agent-dock-form")!.dispatch("submit");
    await flush();
    expect(events).toEqual(["turnStarted", "turnEnded"]);
  });

  it("does not disable pending MCP approval buttons when the attached session ends", async () => {
    const elements = installAgentDom();
    const handle = bindAgentDock(testDeps());
    await handle.refreshStatus();
    await elements.get("agent-dock-attach")!.dispatch("click");
    await flush();
    handle.mcpApprovalRequested(mcpInfo());
    const card = elements.get("agent-dock-messages")!.children.at(-1)!;
    const buttons = card.children[9].children;

    handle.sessionEnded("s1");

    for (const button of buttons) expect(button.disabled).toBe(false);
    expect(elements.get("agent-dock-messages")!.children.includes(card)).toBe(true);
  });
});
