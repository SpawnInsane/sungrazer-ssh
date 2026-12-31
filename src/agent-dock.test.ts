import { describe, expect, it } from "vitest";
import indexHtml from "../index.html?raw";
import {
  agentDockAutonomyBadge,
  agentDockChipText,
  agentDockComposerState,
  agentDockIdentityLabel,
  agentDockReady,
  agentDockStatusNotice,
  agentDockToolStatusLabel,
  bindAgentDock,
  reduceAgentDockEvent,
  type AgentDockAttachment,
  type AgentDockDeps,
} from "./agent-dock";
import type {
  AgentDeviceIdentity,
  AgentEvent,
  AgentPolicySummary,
  AgentProvider,
  AgentProviderDefaults,
  AgentStatus,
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

function mcpInfo(overrides: Partial<McpPendingApproval> = {}): McpPendingApproval {
  return {
    id: "m1",
    session: "s9",
    sessionName: "edge-9",
    command: "rm -rf /tmp/x",
    ...overrides,
  };
}

describe("agent dock pure helpers", () => {
  it("formats the attachment chip", () => {
    expect(agentDockChipText(null, false)).toBe("No session attached");
    expect(agentDockChipText(edgeOne, false)).toBe("Attached to edge-1 · SSH");
    expect(agentDockChipText(edgeOne, true)).toBe("edge-1 · session ended");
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

  it("prioritises policy, provider, and ended-session notices", () => {
    expect(
      agentDockStatusNotice(
        readyStatus({ policyError: "Line 4: unknown policy key.", policy: null }),
        null,
        false,
      ),
    ).toBe("Line 4: unknown policy key.");
    expect(agentDockStatusNotice(readyStatus({ policy: null }), null, false)).toBe(
      "Create the agent instructions file in Settings → AI Agent.",
    );
    expect(agentDockStatusNotice(readyStatus({ providers: [] }), null, false)).toBe(
      "Add and activate a model provider in Settings → AI Agent.",
    );
    expect(agentDockStatusNotice(readyStatus({ active: null }), null, false)).toBe(
      "Add and activate a model provider in Settings → AI Agent.",
    );
    expect(agentDockStatusNotice(readyStatus(), edgeOne, true)).toBe(
      "The attached session ended. Attach to an active SSH tab to continue.",
    );
    expect(agentDockStatusNotice(readyStatus(), edgeOne, false)).toBe("");
  });

  it("computes composer state for ready, busy, and ended sessions", () => {
    expect(agentDockComposerState(true, false, false)).toEqual({
      sendDisabled: false,
      stopHidden: true,
      inputDisabled: false,
    });
    expect(agentDockComposerState(true, true, false)).toEqual({
      sendDisabled: true,
      stopHidden: false,
      inputDisabled: true,
    });
    expect(agentDockComposerState(false, false, false)).toEqual({
      sendDisabled: true,
      stopHidden: true,
      inputDisabled: true,
    });
    expect(agentDockComposerState(true, false, true)).toEqual({
      sendDisabled: true,
      stopHidden: true,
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
      }),
    ).toEqual({
      kind: "approvalRequest",
      id: "a1",
      callId: "t1",
      command: "rm -rf /tmp/x",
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
  "agent-dock-identity",
  "agent-dock-platform",
  "agent-dock-notice",
  "agent-dock-messages",
  "agent-dock-form",
  "agent-dock-input",
  "agent-dock-send",
  "agent-dock-stop",
];

class FakeElement {
  hidden = false;
  disabled = false;
  type = "";
  textContent = "";
  innerHTML = "";
  value = "";
  className = "";
  scrollTop = 0;
  scrollHeight = 0;
  focused = false;
  parent: FakeElement | null = null;
  readonly dataset: Record<string, string> = {};
  readonly children: FakeElement[] = [];
  readonly attributes = new Map<string, string>();
  readonly listeners = new Map<string, Array<(event: unknown) => unknown>>();
  private classes = new Set<string>();

  constructor(readonly tagOrId: string) {}

  readonly classList = {
    toggle: (name: string, force?: boolean): boolean => {
      const on = force === undefined ? !this.classes.has(name) : force;
      if (on) this.classes.add(name);
      else this.classes.delete(name);
      return on;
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
  elements.get("agent-dock-toggle")?.setAttribute("aria-pressed", "false");
  const documentLike = {
    getElementById: (id: string) => elements.get(id) ?? null,
    createElement: (tag: string) => new FakeElement(tag),
  };
  (globalThis as unknown as { document: unknown }).document = documentLike;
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
    activeSession: () => edgeOne,
    mcpPendingApprovals: async () => [],
    approveMcp: async () => undefined,
    openExternalUrl: async () => undefined,
    ...overrides,
  };
}

interface ChatTurn {
  sessionId: string;
  message: string;
  onEvent: (event: AgentEvent) => void;
  resolve: () => void;
  reject: (reason: unknown) => void;
}

function chatHarness() {
  const turns: ChatTurn[] = [];
  const chat: AgentDockDeps["chat"] = (sessionId, message, onEvent) =>
    new Promise<void>((resolve, reject) => {
      turns.push({ sessionId, message, onEvent, resolve, reject });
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
    const conversations: string[] = [];
    const deps = testDeps({
      chat: async (sessionId, message) => {
        calls.push([sessionId, message]);
      },
      newConversation: async (sessionId) => {
        conversations.push(sessionId);
      },
    });
    const handle = bindAgentDock(deps);
    await handle.refreshStatus();
    const input = elements.get("agent-dock-input")!;
    input.value = "  show version  ";
    await elements.get("agent-dock-form")!.dispatch("submit");
    await flush();

    expect(conversations).toEqual(["s1"]);
    expect(calls).toEqual([["s1", "show version"]]);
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
    const handle = bindAgentDock(
      testDeps({
        activeSession: () => null,
        chat: async () => {
          chats += 1;
        },
        newConversation: async () => {
          conversations += 1;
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
        chat: async (sessionId, message) => {
          calls.push([sessionId, message]);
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
    expect(calls).toEqual([["s1", "hello"]]);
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

  it("calls cancel only while a turn is busy and keeps busy until turn completion", async () => {
    const elements = installAgentDom();
    const harness = chatHarness();
    const cancelled: string[] = [];
    const handle = bindAgentDock(
      testDeps({
        chat: harness.chat,
        cancel: async (sessionId) => {
          cancelled.push(sessionId);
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
    expect(cancelled).toEqual(["s1"]);
    expect(stop.hidden).toBe(false);
    expect(send.disabled).toBe(true);

    harness.turns[0].onEvent({ type: "turnComplete", cancelled: true });
    expect(stop.hidden).toBe(true);
    expect(send.disabled).toBe(false);
    harness.turns[0].resolve();
    await flush();
  });

  it("reattaches to a different active tab with a fresh conversation and ignores late events", async () => {
    const elements = installAgentDom();
    const harness = chatHarness();
    const conversations: string[] = [];
    const cancelled: string[] = [];
    let active: AgentDockAttachment | null = edgeOne;
    const handle = bindAgentDock(
      testDeps({
        chat: harness.chat,
        activeSession: () => active,
        newConversation: async (sessionId) => {
          conversations.push(sessionId);
        },
        cancel: async (sessionId) => {
          cancelled.push(sessionId);
        },
      }),
    );
    await handle.refreshStatus();
    const messages = elements.get("agent-dock-messages")!;
    const chip = elements.get("agent-dock-chip")!;
    const notice = elements.get("agent-dock-notice")!;

    await elements.get("agent-dock-attach")!.dispatch("click");
    await flush();
    expect(conversations).toEqual(["s1"]);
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
    expect(cancelled).toEqual(["s1"]);
    expect(conversations).toEqual(["s1", "s2"]);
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

  it("marks the attached session ended, disables the composer, and shows the ended notice", async () => {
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
    expect(chip.textContent).toBe("edge-1 · session ended");
    expect(elements.get("agent-dock-notice")!.textContent).toBe(
      "The attached session ended. Attach to an active SSH tab to continue.",
    );
    expect(elements.get("agent-dock-notice")!.hidden).toBe(false);
    expect(elements.get("agent-dock-send")!.disabled).toBe(true);
    expect(elements.get("agent-dock-input")!.disabled).toBe(true);
    expect(elements.get("agent-dock-stop")!.hidden).toBe(true);
  });

  it("shows an approval card with the exact command, session name, and buttons", async () => {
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
    turn.onEvent({ type: "approvalRequest", id: "a1", callId: "t1", command });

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
    const actions = card.children[3];
    expect(actions.children).toHaveLength(3);
    expect(actions.children[0].className).toBe("button small primary");
    expect(actions.children[0].textContent).toBe("Run once");
    expect(actions.children[1].className).toBe("button small secondary");
    expect(actions.children[1].textContent).toBe("Allow for this run");
    expect(actions.children[2].className).toBe("button small danger");
    expect(actions.children[2].textContent).toBe("Deny");
    expect(messages.scrollTop).toBe(messages.scrollHeight);
  });

  it("sends each approval decision, disables the buttons, and updates the tool card", async () => {
    const cases: Array<{ index: number; decision: ApprovalDecision; state: string }> = [
      { index: 0, decision: "runOnce", state: "Approved…" },
      { index: 1, decision: "allowForRun", state: "Approved…" },
      { index: 2, decision: "deny", state: "Denied" },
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
      turn.onEvent({ type: "approvalRequest", id: "a1", callId: "t1", command: "ls" });
      const card = messages.children.at(-1)!;
      const buttons = card.children[3].children;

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
    turn.onEvent({ type: "approvalRequest", id: "a1", callId: "t1", command: "ls" });
    const card = messages.children.at(-1)!;
    const buttons = card.children[3].children;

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
    turn.onEvent({ type: "approvalRequest", id: "a1", callId: "t1", command: "ls" });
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
        cancel: async (sessionId) => {
          cancelled.push(sessionId);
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
    turn.onEvent({ type: "approvalRequest", id: "a1", callId: "t1", command: "ls" });
    const card = messages.children.at(-1)!;

    await elements.get("agent-dock-stop")!.dispatch("click");
    await flush();
    expect(cancelled).toEqual(["s1"]);

    turn.onEvent({ type: "turnComplete", cancelled: true });
    expect(messages.children.includes(card)).toBe(false);
    expect(messages.children.at(-1)?.className).toBe("agent-note");
    expect(messages.children.at(-1)?.textContent).toBe("Stopped.");
    turn.resolve();
    await flush();
  });

  it("disables pending approval buttons when the attached session ends", async () => {
    const elements = installAgentDom();
    const harness = chatHarness();
    const approvals: Array<[string, ApprovalDecision]> = [];
    const handle = bindAgentDock(
      testDeps({
        chat: harness.chat,
        approve: async (requestId, decision) => {
          approvals.push([requestId, decision]);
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
    turn.onEvent({ type: "approvalRequest", id: "a1", callId: "t1", command: "ls" });
    const card = messages.children.at(-1)!;
    const buttons = card.children[3].children;

    handle.sessionEnded("s1");

    for (const button of buttons) expect(button.disabled).toBe(true);
    expect(messages.children.includes(card)).toBe(true);

    await buttons[0].dispatch("click");
    await flush();
    expect(approvals).toEqual([]);
  });

  it("clears pending approval state when attaching to another tab", async () => {
    const elements = installAgentDom();
    const harness = chatHarness();
    const approvals: Array<[string, ApprovalDecision]> = [];
    let active: AgentDockAttachment | null = edgeOne;
    const handle = bindAgentDock(
      testDeps({
        chat: harness.chat,
        activeSession: () => active,
        approve: async (requestId, decision) => {
          approvals.push([requestId, decision]);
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
    turn.onEvent({ type: "approvalRequest", id: "a1", callId: "t1", command: "ls" });
    const card = messages.children.at(-1)!;
    const buttons = card.children[3].children;

    active = edgeTwo;
    await elements.get("agent-dock-attach")!.dispatch("click");
    await flush();

    expect(messages.children).toHaveLength(0);
    expect(elements.get("agent-dock-chip")!.textContent).toBe("Attached to edge-2 · SSH");

    await buttons[0].dispatch("click");
    await flush();
    expect(approvals).toEqual([]);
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

  it("shows newConversation errors when attaching", async () => {
    const elements = installAgentDom();
    bindAgentDock(
      testDeps({
        newConversation: async () => {
          throw "Conversation could not start.";
        },
      }),
    );
    await elements.get("agent-dock-attach")!.dispatch("click");
    await flush();
    expect(elements.get("agent-dock-notice")!.textContent).toBe(
      "Conversation could not start.",
    );
    expect(elements.get("agent-dock-notice")!.hidden).toBe(false);
    expect(elements.get("agent-dock-chip")!.textContent).toBe("Attached to edge-1 · SSH");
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

  it("resets identity on re-attach and ignores a stale earlier identity response", async () => {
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

  it("keeps the identity label but disables the platform select when the session ends", async () => {
    const elements = installAgentDom();
    const handle = bindAgentDock(testDeps({ deviceIdentity: async () => showIdentity() }));
    await handle.refreshStatus();
    await elements.get("agent-dock-attach")!.dispatch("click");
    await flush();

    const select = elements.get("agent-dock-platform")!;
    expect(select.disabled).toBe(false);
    handle.sessionEnded("s1");

    expect(elements.get("agent-dock-identity")!.textContent).toBe(
      "Show-style CLI 17.9 · detected by banner",
    );
    expect(select.disabled).toBe(true);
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
    expect(card.children[3].className).toBe("agent-approval-state");
    expect(card.children[3].hidden).toBe(true);
    const actions = card.children[4];
    expect(actions.className).toBe("agent-approval-actions");
    expect(actions.children).toHaveLength(3);
    expect(actions.children[0].className).toBe("button small primary");
    expect(actions.children[0].textContent).toBe("Run once");
    expect(actions.children[1].className).toBe("button small secondary");
    expect(actions.children[1].textContent).toBe("Allow for this run");
    expect(actions.children[2].className).toBe("button small danger");
    expect(actions.children[2].textContent).toBe("Deny");
    expect(messages.scrollTop).toBe(messages.scrollHeight);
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
      { index: 0, decision: "runOnce", state: "Approved…" },
      { index: 1, decision: "allowForRun", state: "Approved…" },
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
      const buttons = card.children[4].children;

      await buttons[index].dispatch("click");
      await flush();

      expect(approvals).toEqual([["m1", decision]]);
      for (const button of buttons) expect(button.disabled).toBe(true);
      expect(messages.children.includes(card)).toBe(true);
      expect(card.children[3].hidden).toBe(false);
      expect(card.children[3].textContent).toBe(state);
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
    const buttons = card.children[4].children;

    const click = buttons[0].dispatch("click");
    for (const button of buttons) expect(button.disabled).toBe(true);
    expect(card.children[3].hidden).toBe(true);
    release!();
    await click;
    await flush();

    for (const button of buttons) expect(button.disabled).toBe(true);
    expect(card.children[3].textContent).toBe("Approved…");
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
    const buttons = card.children[4].children;

    await buttons[0].dispatch("click");
    await flush();

    const notice = elements.get("agent-dock-notice")!;
    expect(notice.textContent).toBe("Approval is no longer waiting.");
    expect(notice.hidden).toBe(false);
    for (const button of buttons) expect(button.disabled).toBe(false);
    expect(messages.children.includes(card)).toBe(true);
    expect(card.children[3].hidden).toBe(true);
    expect(card.children[3].textContent).toBe("");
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

  it("keeps pending MCP approval cards when the conversation completes or is cleared", async () => {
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
    turn.onEvent({ type: "approvalRequest", id: "a1", callId: "t1", command: "ls" });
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

  it("does not disable pending MCP approval buttons when the attached session ends", async () => {
    const elements = installAgentDom();
    const handle = bindAgentDock(testDeps());
    await handle.refreshStatus();
    await elements.get("agent-dock-attach")!.dispatch("click");
    await flush();
    handle.mcpApprovalRequested(mcpInfo());
    const card = elements.get("agent-dock-messages")!.children.at(-1)!;
    const buttons = card.children[4].children;

    handle.sessionEnded("s1");

    for (const button of buttons) expect(button.disabled).toBe(false);
    expect(elements.get("agent-dock-messages")!.children.includes(card)).toBe(true);
  });
});
