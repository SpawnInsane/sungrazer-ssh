import { describe, expect, it } from "vitest";
import indexHtml from "../index.html?raw";
import {
  AUDIT_HISTORY_LIMIT,
  auditOutcomeLabel,
  auditTargetLabel,
  bindAgentAuditHistory,
  formatAuditEntry,
  formatAuditTime,
  type AgentAuditDeps,
} from "./agent-audit";
import type { AgentAuditEntryView } from "./desktop";

class FakeElement {
  readonly listeners = new Map<string, Array<(event?: unknown) => unknown>>();
  readonly children: FakeElement[] = [];
  readonly classList = {
    classes: new Set<string>(),
    add: (name: string) => this.classList.classes.add(name),
    remove: (name: string) => this.classList.classes.delete(name),
    toggle: (name: string, force?: boolean) => {
      const on = force ?? !this.classList.classes.has(name);
      if (on) this.classList.classes.add(name);
      else this.classList.classes.delete(name);
      return on;
    },
    contains: (name: string) => this.classList.classes.has(name),
  };
  value = "";
  checked = false;
  hidden = false;
  disabled = false;
  textContent: string | null = "";
  className = "";
  type = "";
  constructor(readonly tag: string) {}

  addEventListener(type: string, listener: (event?: unknown) => unknown): void {
    const handlers = this.listeners.get(type) ?? [];
    handlers.push(listener);
    this.listeners.set(type, handlers);
  }

  async dispatch(type: string, event: unknown = {}): Promise<void> {
    for (const handler of this.listeners.get(type) ?? []) await handler(event);
  }

  append(...nodes: FakeElement[]): void {
    this.children.push(...nodes);
  }

  replaceChildren(...nodes: FakeElement[]): void {
    this.children.splice(0, this.children.length, ...nodes);
  }
}

const auditIds = ["agent-audit-refresh", "agent-audit-clear", "agent-audit-status", "agent-audit-list"];

function installDom(omit?: string): Map<string, FakeElement> {
  const elements = new Map<string, FakeElement>();
  for (const id of auditIds) {
    if (id === omit) continue;
    elements.set(id, new FakeElement(id.endsWith("refresh") || id.endsWith("clear") ? "button" : "div"));
  }
  const documentLike = {
    getElementById: (id: string) => elements.get(id) ?? null,
    createElement: (tag: string) => new FakeElement(tag),
  };
  (globalThis as unknown as { document: unknown }).document = documentLike;
  return elements;
}

function sampleEntry(overrides: Partial<AgentAuditEntryView> = {}): AgentAuditEntryView {
  return {
    timeMs: Date.UTC(2026, 11, 31, 14, 3, 5),
    target: "agent",
    tool: "read_terminal",
    outcome: "auto",
    source: "policy",
    category: "tool_allowed",
    ruleCodes: ["tool_allowed"],
    session: "s-0123456789abcdef",
    client: null,
    ...overrides,
  };
}

function testDeps(overrides: Partial<AgentAuditDeps> = {}): AgentAuditDeps {
  return {
    history: async () => [],
    clear: async () => [],
    ...overrides,
  };
}

describe("agent audit helpers", () => {
  it("labels targets and outcomes and formats times deterministically", () => {
    expect(auditTargetLabel("agent")).toBe("Agent");
    expect(auditTargetLabel("mcp")).toBe("MCP");
    expect(auditOutcomeLabel("auto")).toBe("auto-allowed");
    expect(auditOutcomeLabel("approved")).toBe("approved");
    expect(auditOutcomeLabel("denied")).toBe("denied");
    expect(formatAuditTime(Date.UTC(2026, 11, 31, 14, 3, 5))).toBe("2026-12-31 14:03:05 UTC");
    expect(formatAuditTime(Number.NaN)).toBe("Unknown time");
  });

  it("formats a row from fixed codes and pseudonyms only", () => {
    const text = formatAuditEntry(
      sampleEntry({
        target: "mcp",
        tool: "run_command",
        outcome: "denied",
        source: "approval",
        category: "command_ask",
        ruleCodes: ["tool_allowed", "command_ask", "capability_ask"],
        client: "c-fedcba9876543210",
      }),
    );
    expect(text).toContain("2026-12-31 14:03:05 UTC");
    expect(text).toContain("MCP");
    expect(text).toContain("run_command");
    expect(text).toContain("denied");
    expect(text).toContain("approval");
    expect(text).toContain("category command_ask");
    expect(text).toContain("rules tool_allowed, command_ask, capability_ask");
    expect(text).toContain("session s-0123456789abcdef");
    expect(text).toContain("client c-fedcba9876543210");
    expect(formatAuditEntry(sampleEntry({ ruleCodes: [], session: null }))).toContain("rules none");
  });
});

describe("AI access decision history UI", () => {
  it("ships refresh and clear controls at the bottom of the AI access pane", () => {
    for (const id of auditIds) {
      expect(indexHtml).toContain(`id="${id}"`);
    }
    const paneStart = indexHtml.indexOf('id="settings-pane-access"');
    const paneEnd = indexHtml.indexOf('id="settings-pane-transfer"');
    const refresh = indexHtml.indexOf('id="agent-audit-refresh"');
    const clients = indexHtml.indexOf('id="mcp-client-status"');
    expect(paneStart).toBeGreaterThan(-1);
    expect(paneEnd).toBeGreaterThan(paneStart);
    expect(refresh).toBeGreaterThan(clients);
    expect(refresh).toBeLessThan(paneEnd);
    expect(indexHtml.indexOf('id="agent-audit-list"')).toBeGreaterThan(refresh);
    expect(indexHtml).toContain("never commands, arguments, output");
  });

  it("names the missing element instead of binding to null", () => {
    installDom("agent-audit-clear");
    expect(() => bindAgentAuditHistory(testDeps())).toThrow(/#agent-audit-clear/);
  });

  it("refreshes history newest first with codes and pseudonymous IDs", async () => {
    const elements = installDom();
    const older = sampleEntry({
      timeMs: Date.UTC(2026, 11, 31, 12, 0, 0),
      outcome: "denied",
      source: "approval",
      category: "tool_ask",
      ruleCodes: ["tool_ask"],
    });
    const newer = sampleEntry({
      timeMs: Date.UTC(2026, 11, 31, 13, 0, 0),
      target: "mcp",
      tool: "run_command",
      outcome: "approved",
      source: "approval",
      category: "command_ask",
      ruleCodes: ["tool_allowed", "command_ask"],
      client: "c-0011223344556677",
    });
    const history = bindAgentAuditHistory(testDeps({ history: async () => [older, newer] }));
    await history.refresh();
    const rows = elements.get("agent-audit-list")!.children;
    expect(rows).toHaveLength(2);
    expect(rows[0].className).toBe("agent-audit-row");
    expect(rows[0].textContent).toContain("13:00:00 UTC");
    expect(rows[0].textContent).toContain("MCP");
    expect(rows[0].textContent).toContain("approved");
    expect(rows[0].textContent).toContain("client c-0011223344556677");
    expect(rows[1].textContent).toContain("12:00:00 UTC");
    expect(rows[1].textContent).toContain("denied");
    expect(elements.get("agent-audit-status")!.textContent).toContain("2 recorded decisions");
  });

  it("shows an empty state when nothing has been recorded", async () => {
    const elements = installDom();
    const history = bindAgentAuditHistory(testDeps());
    await history.refresh();
    const rows = elements.get("agent-audit-list")!.children;
    expect(rows).toHaveLength(1);
    expect(rows[0].textContent).toBe("No decisions recorded yet.");
    expect(elements.get("agent-audit-status")!.textContent).toContain("No recorded decisions");
  });

  it("clears the local history and reports errors without throwing", async () => {
    const elements = installDom();
    let cleared = 0;
    const history = bindAgentAuditHistory(
      testDeps({
        history: async () => [sampleEntry()],
        clear: async () => {
          cleared += 1;
          return [];
        },
      }),
    );
    await history.refresh();
    expect(elements.get("agent-audit-list")!.children[0].textContent).toContain("read_terminal");
    await elements.get("agent-audit-clear")!.dispatch("click");
    expect(cleared).toBe(1);
    expect(elements.get("agent-audit-list")!.children[0].textContent).toBe(
      "No decisions recorded yet.",
    );
    expect(elements.get("agent-audit-status")!.textContent).toBe("Cleared the local audit history.");

    const failing = bindAgentAuditHistory(
      testDeps({
        history: async () => {
          throw new Error("The local audit history file is malformed.");
        },
      }),
    );
    await failing.refresh();
    expect(elements.get("agent-audit-status")!.textContent).toContain("malformed");
    expect(elements.get("agent-audit-status")!.classList.contains("form-error")).toBe(true);
    expect(AUDIT_HISTORY_LIMIT).toBe(200);
  });
});
