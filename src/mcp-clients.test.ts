import { describe, expect, it } from "vitest";
import indexHtml from "../index.html?raw";
import {
  bindMcpClients,
  defaultMcpClientPermissions,
  permissionSummary,
  readMcpClientPermissions,
  tokenNotice,
  type McpClientsDeps,
} from "./mcp-clients";
import type { McpClientCreated, McpClientsStatus } from "./desktop";

class FakeElement {
  readonly listeners = new Map<string, Array<(event?: unknown) => unknown>>();
  readonly children: FakeElement[] = [];
  readonly classList = {
    classes: new Set<string>(),
    add: (name: string) => this.classList.classes.add(name),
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

const clientIds = [
  "mcp-client-name",
  "mcp-clients-list",
  "mcp-client-status",
  "mcp-client-secret",
  "mcp-client-create",
  "mcp-client-perm-list-sessions",
  "mcp-client-perm-read-terminal",
  "mcp-client-perm-device-identity",
  "mcp-client-perm-run-command",
  "mcp-client-perm-list-devices",
  "mcp-client-perm-open-session",
  "mcp-client-perm-close-session",
  "mcp-client-perm-reconnect-session",
];

const defaultCheckedIds = new Set([
  "mcp-client-perm-list-sessions",
  "mcp-client-perm-read-terminal",
  "mcp-client-perm-device-identity",
]);

function installDom(omit?: string): Map<string, FakeElement> {
  const elements = new Map<string, FakeElement>();
  for (const id of clientIds) {
    if (id === omit) continue;
    const element = new FakeElement(id.endsWith("create") ? "button" : "div");
    if (defaultCheckedIds.has(id)) element.checked = true;
    if (id === "mcp-client-secret") element.hidden = true;
    elements.set(id, element);
  }
  (globalThis as unknown as { document: unknown }).document = {
    getElementById: (id: string) => elements.get(id) ?? null,
    createElement: (tag: string) => new FakeElement(tag),
  };
  return elements;
}

const readOnlyClient = {
  id: "c1",
  name: "Dashboard",
  permissions: {
    listSessions: true,
    readTerminal: true,
    deviceIdentity: true,
    runCommand: false,
    listDevices: false,
    openSession: false,
    closeSession: false,
    reconnectSession: false,
  },
  legacy: false,
};

function sampleStatus(overrides: Partial<McpClientsStatus> = {}): McpClientsStatus {
  return {
    legacyTokenPresent: true,
    clients: [
      {
        id: "legacy",
        name: "Default token client",
        permissions: {
          listSessions: true,
          readTerminal: true,
          deviceIdentity: true,
          runCommand: true,
          listDevices: false,
          openSession: false,
          closeSession: false,
          reconnectSession: false,
        },
        legacy: true,
      },
      readOnlyClient,
    ],
    ...overrides,
  };
}

const created: McpClientCreated = {
  client: readOnlyClient,
  token: "a".repeat(64),
};

function testDeps(overrides: Partial<McpClientsDeps> = {}): McpClientsDeps {
  return {
    status: async () => sampleStatus(),
    create: async () => created,
    updatePermissions: async () => sampleStatus(),
    regenerateToken: async () => created,
    revoke: async () => sampleStatus({ clients: [] }),
    ...overrides,
  };
}

describe("MCP client helpers", () => {
  it("defaults new clients to no command execution or lifecycle access and summarises granted tools", () => {
    expect(defaultMcpClientPermissions()).toEqual({
      listSessions: true,
      readTerminal: true,
      deviceIdentity: true,
      runCommand: false,
      listDevices: false,
      openSession: false,
      closeSession: false,
      reconnectSession: false,
    });
    expect(permissionSummary(defaultMcpClientPermissions())).not.toContain("Run commands");
    expect(permissionSummary(defaultMcpClientPermissions())).not.toContain("Open approved");
    expect(
      permissionSummary({
        listSessions: false,
        readTerminal: false,
        deviceIdentity: false,
        runCommand: false,
        listDevices: false,
        openSession: false,
        closeSession: false,
        reconnectSession: false,
      }),
    ).toBe("No tools");
    expect(
      readMcpClientPermissions({
        listSessions: { checked: true },
        readTerminal: { checked: false },
        deviceIdentity: { checked: true },
        runCommand: { checked: true },
        listDevices: { checked: true },
        openSession: { checked: false },
        closeSession: { checked: true },
        reconnectSession: { checked: false },
      }),
    ).toEqual({
      listSessions: true,
      readTerminal: false,
      deviceIdentity: true,
      runCommand: true,
      listDevices: true,
      openSession: false,
      closeSession: true,
      reconnectSession: false,
    });
  });

  it("shows a created token once with the client name", () => {
    const notice = tokenNotice(created);
    expect(notice).toContain("Dashboard");
    expect(notice).toContain(created.token);
    expect(notice).toContain("shown once");
  });
});

describe("MCP client settings UI", () => {
  it("ships the AI access controls", () => {
    for (const id of [...clientIds, "mcp-client-form"]) {
      expect(indexHtml).toContain(`id="${id}"`);
    }
  });

  it("names the missing element instead of binding to null", () => {
    installDom("mcp-clients-list");
    expect(() => bindMcpClients(testDeps())).toThrow(/#mcp-clients-list/);
  });

  it("lists clients with permissions and creates a client showing its token once", async () => {
    const elements = installDom();
    const createdNames: Array<{ name: string; runCommand: boolean }> = [];
    const createdPermissions: Array<Record<string, boolean>> = [];
    const settings = bindMcpClients(
      testDeps({
        create: async (name, permissions) => {
          createdNames.push({ name, runCommand: permissions.runCommand });
          createdPermissions.push({ ...permissions });
          return created;
        },
      }),
    );
    await settings.refresh();
    const list = elements.get("mcp-clients-list")!;
    expect(list.children).toHaveLength(2);
    expect(list.children[0].children[0].textContent).toContain("Default token client");
    expect(list.children[1].children[0].textContent).toBe("Dashboard");
    expect(elements.get("mcp-client-secret")!.hidden).toBe(true);

    elements.get("mcp-client-name")!.value = "Lab harness";
    elements.get("mcp-client-perm-run-command")!.checked = true;
    elements.get("mcp-client-perm-list-devices")!.checked = true;
    elements.get("mcp-client-perm-open-session")!.checked = true;
    await elements.get("mcp-client-create")!.dispatch("click");
    expect(createdNames).toEqual([{ name: "Lab harness", runCommand: true }]);
    expect(createdPermissions[0]).toMatchObject({ listDevices: true, openSession: true, closeSession: false, reconnectSession: false });
    expect(elements.get("mcp-client-secret")!.hidden).toBe(false);
    expect(elements.get("mcp-client-secret")!.textContent).toContain(created.token);
    expect(elements.get("mcp-client-secret")!.textContent).toContain("shown once");
    expect(elements.get("mcp-client-status")!.textContent).toContain("Created Dashboard");
  });

  it("regenerates and revokes a custom client but not the legacy default", async () => {
    const elements = installDom();
    const regenerated: string[] = [];
    const revoked: string[] = [];
    const settings = bindMcpClients(
      testDeps({
        regenerateToken: async (id) => {
          regenerated.push(id);
          return created;
        },
        revoke: async (id) => {
          revoked.push(id);
          return sampleStatus({ clients: [readOnlyClient] });
        },
      }),
    );
    await settings.refresh();
    const custom = elements.get("mcp-clients-list")!.children[1];
    const buttons = custom.children.filter((child) => child.tag === "button");
    expect(buttons.map((button) => button.textContent)).toEqual(["Regenerate token", "Revoke"]);
    await buttons[0].dispatch("click");
    expect(regenerated).toEqual(["c1"]);
    expect(elements.get("mcp-client-secret")!.textContent).toContain(created.token);

    const customAgain = elements.get("mcp-clients-list")!.children[1];
    const revokeButton = customAgain.children.filter((child) => child.tag === "button").at(-1)!;
    await revokeButton.dispatch("click");
    expect(revoked).toEqual(["c1"]);
  });

  it("serializes permission updates and disables the row while saving", async () => {
    const elements = installDom();
    const calls: Array<Record<string, boolean>> = [];
    let resolveUpdate!: (value: McpClientsStatus) => void;
    const update = new Promise<McpClientsStatus>((resolve) => {
      resolveUpdate = resolve;
    });
    const settings = bindMcpClients(
      testDeps({
        updatePermissions: (_id, permissions) => {
          calls.push({ ...permissions });
          return update;
        },
      }),
    );
    await settings.refresh();
    const row = elements.get("mcp-clients-list")!.children[1];
    const labels = row.children.filter((child) => child.tag === "label");
    const inputs = labels.map((label) => label.children[0]);
    const runCommand = inputs[3];
    const listDevices = inputs[4];
    expect(runCommand.checked).toBe(false);

    runCommand.checked = true;
    const saving = runCommand.dispatch("change");
    await Promise.resolve();
    expect(calls).toHaveLength(1);
    expect(calls[0]).toMatchObject({ runCommand: true, listDevices: false });
    expect(inputs.every((input) => input.disabled)).toBe(true);

    listDevices.checked = true;
    await listDevices.dispatch("change");
    expect(calls).toHaveLength(1);
    expect(listDevices.checked).toBe(false);

    resolveUpdate(
      sampleStatus({
        clients: [
          sampleStatus().clients[0],
          { ...readOnlyClient, permissions: { ...readOnlyClient.permissions, runCommand: true } },
        ],
      }),
    );
    await saving;
    const updatedInputs = elements
      .get("mcp-clients-list")!
      .children[1].children.filter((child) => child.tag === "label")
      .map((label) => label.children[0]);
    expect(updatedInputs[3].checked).toBe(true);
    expect(updatedInputs.every((input) => !input.disabled)).toBe(true);
    expect(elements.get("mcp-client-status")!.textContent).toBe("Updated permissions for Dashboard.");
  });

  it("rejects a blank client name before calling the backend", async () => {
    const elements = installDom();
    let calls = 0;
    const settings = bindMcpClients(
      testDeps({
        create: async () => {
          calls += 1;
          return created;
        },
      }),
    );
    await settings.refresh();
    elements.get("mcp-client-name")!.value = "   ";
    await elements.get("mcp-client-create")!.dispatch("click");
    expect(calls).toBe(0);
    expect(elements.get("mcp-client-status")!.textContent).toContain("Enter a name");
  });
});
