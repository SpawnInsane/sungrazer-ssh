import { describe, expect, it } from "vitest";
import indexHtml from "../index.html?raw";
import {
  bindAgentScope,
  bindSessionShareControls,
  formatScopeAssignment,
  parseScopeConnections,
  scopeKeyForDevice,
  scopeKeyForFolder,
  scopeTargetLabel,
  toggleSessionShare,
  writeScopeConnections,
  type AgentScopeDeps,
} from "./agent-scope";
import type { ScopeStatusView, SessionShareView } from "./desktop";

class FakeElement {
  readonly listeners = new Map<string, Array<(event?: unknown) => unknown>>();
  readonly attributes = new Map<string, string>();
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

  setAttribute(name: string, value: string): void {
    this.attributes.set(name, value);
  }
}

const scopeIds = [
  "scope-target-kind",
  "scope-device-select",
  "scope-device-field",
  "scope-folder-field",
  "scope-folder-input",
  "scope-folder-options",
  "scope-policy-text",
  "scope-save",
  "scope-clear",
  "scope-status",
  "scope-global-status",
  "scope-assignments",
  "scope-connections-enabled",
  "scope-connections-list-devices",
  "scope-connections-open-session",
  "scope-connections-close-session",
  "scope-connections-reconnect-session",
  "scope-connections-max-concurrent",
];

function installDom(omit?: string): Map<string, FakeElement> {
  const elements = new Map<string, FakeElement>();
  for (const id of scopeIds) {
    if (id === omit) continue;
    const element = new FakeElement(id === "scope-target-kind" ? "select" : "div");
    if (id === "scope-target-kind") element.value = "device";
    elements.set(id, element);
  }
  const documentLike = {
    getElementById: (id: string) => elements.get(id) ?? null,
    createElement: (tag: string) => new FakeElement(tag),
  };
  (globalThis as unknown as { document: unknown }).document = documentLike;
  return elements;
}

const sampleGlobal = {
  version: 2,
  autonomy: "confirm",
  tools: {},
  capabilities: {},
  commands: {},
  sessions: {},
  approvals: {},
  limits: {},
  privacy: {},
  mcp: { enabled: true, sharedSessionsOnly: true },
  audit: {},
  usage: {},
};

function sampleStatus(overrides: Partial<ScopeStatusView> = {}): ScopeStatusView {
  return {
    global: sampleGlobal,
    globalError: null,
    assignments: [],
    devices: [
      { id: "d1", name: "Core", folder: "Lab" },
      { id: "d2", name: "Edge", folder: "Prod/Access" },
    ],
    folders: ["Lab", "Prod", "Prod/Access"],
    ...overrides,
  };
}

function testDeps(overrides: Partial<AgentScopeDeps> = {}): AgentScopeDeps {
  return {
    status: async () => sampleStatus(),
    save: async () => sampleStatus(),
    remove: async () => sampleStatus(),
    ...overrides,
  };
}

describe("agent scope helpers", () => {
  it("canonicalises scope keys and rejects empty or traversing folder paths", () => {
    expect(scopeKeyForDevice(" d1 ")).toBe("device:d1");
    expect(scopeKeyForFolder(" Lab / Core ")).toBe("folder:Lab/Core");
    expect(scopeKeyForFolder("")).toBeNull();
    expect(scopeKeyForFolder("Lab//Core")).toBeNull();
    expect(scopeKeyForFolder("Lab/../Core")).toBeNull();
    expect(scopeTargetLabel("folder:Lab/Core")).toBe("Folder Lab/Core");
  });

  it("parses and rewrites an explicit local connections grant without touching other lines", () => {
    const base = "---\nversion: 2\nautonomy: confirm\nmcp:\n  enabled: true\n---\nLocal body.\n";
    expect(parseScopeConnections(base)).toBeNull();
    const written = writeScopeConnections(base, {
      listDevices: "allow",
      openSession: "allow",
      closeSession: "ask",
      reconnectSession: "deny",
      maxConcurrentSessions: "3",
    });
    expect(written).toContain(
      "connections:\n  list_devices: allow\n  open_session: allow\n  close_session: ask\n  reconnect_session: deny\n  max_concurrent_sessions: 3\n  agent_owned_only: true",
    );
    expect(written).toContain("mcp:\n  enabled: true");
    expect(written.endsWith("---\nLocal body.\n")).toBe(true);
    expect(parseScopeConnections(written)).toEqual({
      listDevices: "allow",
      openSession: "allow",
      closeSession: "ask",
      reconnectSession: "deny",
      maxConcurrentSessions: "3",
    });
    // Replacing an existing block updates it in place, and removing restores
    // the original document without a connections section.
    const replaced = writeScopeConnections(written, {
      listDevices: "ask",
      openSession: "deny",
      closeSession: "deny",
      reconnectSession: "deny",
      maxConcurrentSessions: "1",
    });
    expect(parseScopeConnections(replaced)?.listDevices).toBe("ask");
    expect(writeScopeConnections(written, null)).toBe(base);
  });

  it("keeps built-in and MCP sharing independent when toggling either one", () => {
    const start = { builtin: false, mcp: false };
    const builtin = toggleSessionShare(start, "builtin", true);
    expect(builtin).toEqual({ builtin: true, mcp: false });
    const both = toggleSessionShare(builtin, "mcp", true);
    expect(both).toEqual({ builtin: true, mcp: true });
    const mcpOnly = toggleSessionShare(both, "builtin", false);
    expect(mcpOnly).toEqual({ builtin: false, mcp: true });
  });

  it("summarises invalid and valid scoped policies without claiming they loosen global", () => {
    expect(
      formatScopeAssignment({
        key: "device:d1",
        kind: "device",
        policy: "bad",
        report: null,
        error: "Line 1: missing frontmatter",
      }),
    ).toContain("Invalid policy");
    expect(
      formatScopeAssignment({
        key: "device:d1",
        kind: "device",
        policy: "ok",
        report: sampleGlobal,
        error: null,
      }),
    ).toContain("only restricts the global");
  });
});

describe("AI access settings UI", () => {
  it("ships every control the AI access pane binds", () => {
    for (const id of [...scopeIds, "settings-pane-access", "scope-global-status"]) {
      expect(indexHtml).toContain(`id="${id}"`);
    }
    expect(indexHtml).toContain('data-settings-pane="access"');
  });

  it("names the missing element instead of binding to null", () => {
    installDom("scope-policy-text");
    expect(() => bindAgentScope(testDeps())).toThrow(/#scope-policy-text/);
  });

  it("refreshes devices and saves a restrictive device policy", async () => {
    const elements = installDom();
    const calls: Array<{ key: string; policy: string }> = [];
    const scope = bindAgentScope(
      testDeps({
        save: async (key, policy) => {
          calls.push({ key, policy });
          return sampleStatus({
            assignments: [{ key, kind: "device", policy, report: sampleGlobal, error: null }],
          });
        },
      }),
    );
    await scope.refresh();
    const deviceSelect = elements.get("scope-device-select")!;
    expect(deviceSelect.children.map((option) => option.value)).toEqual(["d1", "d2"]);
    expect(elements.get("scope-global-status")!.textContent).toContain("only add restrictions");

    deviceSelect.value = "d2";
    elements.get("scope-policy-text")!.value = "---\nversion: 2\nautonomy: confirm\n---\n";
    await elements.get("scope-save")!.dispatch("click");
    expect(calls).toEqual([{ key: "device:d2", policy: "---\nversion: 2\nautonomy: confirm\n---\n" }]);
    expect(elements.get("scope-status")!.textContent).toContain("Saved the restricted policy");
    expect(elements.get("scope-assignments")!.children).toHaveLength(1);
  });

  it("adds an explicit local connection grant from the AI access settings", async () => {
    const elements = installDom();
    const calls: Array<{ key: string; policy: string }> = [];
    const scope = bindAgentScope(
      testDeps({
        save: async (key, policy) => {
          calls.push({ key, policy });
          return sampleStatus({
            assignments: [{ key, kind: "device", policy, report: sampleGlobal, error: null }],
          });
        },
      }),
    );
    await scope.refresh();
    elements.get("scope-device-select")!.value = "d1";
    const policyText = elements.get("scope-policy-text")!;
    policyText.value = "---\nversion: 2\nautonomy: confirm\n---\n";
    await policyText.dispatch("input");
    expect(elements.get("scope-connections-enabled")!.checked).toBe(false);

    const enabled = elements.get("scope-connections-enabled")!;
    enabled.checked = true;
    elements.get("scope-connections-list-devices")!.value = "allow";
    elements.get("scope-connections-open-session")!.value = "allow";
    elements.get("scope-connections-max-concurrent")!.value = "2";
    await enabled.dispatch("change");
    expect(policyText.value).toContain("connections:\n  list_devices: allow\n");
    expect(policyText.value).toContain("  max_concurrent_sessions: 2\n");

    await elements.get("scope-save")!.dispatch("click");
    expect(calls).toHaveLength(1);
    expect(calls[0]?.key).toBe("device:d1");
    expect(calls[0]?.policy).toContain("connections:");
    expect(calls[0]?.policy).toContain("  open_session: allow\n");
  });

  it("preserves the selected device when rebuilding options for editing", async () => {
    const elements = installDom();
    const calls: Array<{ key: string; policy: string }> = [];
    const scope = bindAgentScope(
      testDeps({
        status: async () =>
          sampleStatus({
            assignments: [
              {
                key: "device:d2",
                kind: "device",
                policy: "---\nversion: 2\nautonomy: confirm\n---\n",
                report: sampleGlobal,
                error: null,
              },
            ],
          }),
        save: async (key, policy) => {
          calls.push({ key, policy });
          return sampleStatus();
        },
      }),
    );
    const deviceSelect = elements.get("scope-device-select")!;
    const replace = deviceSelect.replaceChildren.bind(deviceSelect);
    deviceSelect.replaceChildren = (...nodes) => {
      replace(...nodes);
      deviceSelect.value = nodes[0]?.value ?? "";
    };
    await scope.refresh();
    const row = elements.get("scope-assignments")!.children[0];
    await row.children[2].dispatch("click");
    expect(deviceSelect.value).toBe("d2");
    await elements.get("scope-save")!.dispatch("click");
    expect(calls[0]?.key).toBe("device:d2");
  });

  it("switches to folder mode, requires a valid path, and deletes saved policies", async () => {
    const elements = installDom();
    const removed: string[] = [];
    const scope = bindAgentScope(
      testDeps({
        status: async () =>
          sampleStatus({
            assignments: [
              {
                key: "folder:Prod",
                kind: "folder",
                policy: "ok",
                report: sampleGlobal,
                error: null,
              },
            ],
          }),
        remove: async (key) => {
          removed.push(key);
          return sampleStatus();
        },
      }),
    );
    await scope.refresh();
    const kind = elements.get("scope-target-kind")!;
    kind.value = "folder";
    await kind.dispatch("change");
    expect(elements.get("scope-device-field")!.hidden).toBe(true);
    expect(elements.get("scope-folder-field")!.hidden).toBe(false);

    elements.get("scope-folder-input")!.value = "Lab / Core";
    expect(scope.selectedKey()).toBe("folder:Lab/Core");
    elements.get("scope-folder-input")!.value = "Lab//Core";
    expect(scope.selectedKey()).toBeNull();

    const row = elements.get("scope-assignments")!.children[0];
    const removeButton = row.children[row.children.length - 1];
    await removeButton.dispatch("click");
    expect(removed).toEqual(["folder:Prod"]);
    expect(elements.get("scope-status")!.textContent).toContain("Removed the policy");
  });
});

describe("session share controls", () => {
  function shareView(overrides: Partial<SessionShareView> = {}): SessionShareView {
    return { id: "s1", name: "Core", builtin: false, mcp: false, ...overrides };
  }

  function appendRow(
    controls: ReturnType<typeof bindSessionShareControls>,
    session: { id?: string; name: string },
  ): { row: FakeElement; inputs: FakeElement[] } {
    const row = new FakeElement("div");
    controls.append(row as unknown as HTMLElement, session);
    const labels = row.children.filter((child) => child.tag === "label");
    return { row, inputs: labels.map((label) => label.children[0]) };
  }

  it("stays disabled until shares load and serializes rapid toggles", async () => {
    installDom();
    let resolveLoad!: (shares: SessionShareView[]) => void;
    const load = new Promise<SessionShareView[]>((resolve) => {
      resolveLoad = resolve;
    });
    let resolveSave!: (share: SessionShareView) => void;
    const saveCalls: Array<[string, boolean, boolean]> = [];
    let settled = 0;
    const controls = bindSessionShareControls({
      load: () => load,
      save: (id, builtin, mcp) => {
        saveCalls.push([id, builtin, mcp]);
        return new Promise<SessionShareView>((resolve) => {
          resolveSave = resolve;
        });
      },
      onError: () => {
        throw new Error("unexpected save error");
      },
      onSettled: () => {
        settled += 1;
      },
    });

    const before = appendRow(controls, { id: "s1", name: "Core" });
    expect(before.inputs.every((input) => input.disabled)).toBe(true);
    before.inputs[0].checked = true;
    await before.inputs[0].dispatch("change");
    expect(saveCalls).toEqual([]);
    expect(before.inputs[0].checked).toBe(false);

    resolveLoad([shareView({ builtin: true, mcp: false })]);
    await controls.refresh();
    const loaded = appendRow(controls, { id: "s1", name: "Core" });
    expect(loaded.inputs.map((input) => input.checked)).toEqual([true, false]);
    expect(loaded.inputs.every((input) => !input.disabled)).toBe(true);

    loaded.inputs[0].checked = false;
    const saving = loaded.inputs[0].dispatch("change");
    await Promise.resolve();
    expect(saveCalls).toEqual([["s1", false, false]]);
    expect(loaded.inputs.every((input) => input.disabled)).toBe(true);

    loaded.inputs[1].checked = true;
    await loaded.inputs[1].dispatch("change");
    expect(saveCalls).toEqual([["s1", false, false]]);
    expect(loaded.inputs[1].checked).toBe(false);

    resolveSave(shareView({ builtin: false, mcp: false }));
    await saving;
    expect(settled).toBe(1);
    const after = appendRow(controls, { id: "s1", name: "Core" });
    expect(after.inputs.map((input) => input.checked)).toEqual([false, false]);
    expect(after.inputs.every((input) => !input.disabled)).toBe(true);

    controls.prepare();
    const stale = appendRow(controls, { id: "s1", name: "Core" });
    expect(stale.inputs.every((input) => input.disabled)).toBe(true);
  });

  it("rolls back a failed share save and reports the error", async () => {
    installDom();
    const errors: string[] = [];
    let rejectSave!: (reason: unknown) => void;
    const controls = bindSessionShareControls({
      load: async () => [shareView({ builtin: true, mcp: false })],
      save: () =>
        new Promise<SessionShareView>((_resolve, reject) => {
          rejectSave = reject;
        }),
      onError: (text) => errors.push(text),
    });
    await controls.refresh();
    const { inputs } = appendRow(controls, { id: "s1", name: "Core" });
    inputs[0].checked = false;
    const saving = inputs[0].dispatch("change");
    await Promise.resolve();
    rejectSave(new Error("Share save failed."));
    await saving;
    expect(inputs[0].checked).toBe(true);
    expect(inputs.every((input) => !input.disabled)).toBe(true);
    expect(errors).toEqual(["Share save failed."]);
  });
});
