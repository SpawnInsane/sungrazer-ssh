import type { McpClientCreated, McpClientsStatus, McpClientPermissions, McpClientView } from "./desktop";
import { errorMessage } from "./agent-scope";

export const MCP_CLIENT_PERMISSION_LABELS: ReadonlyArray<{ key: keyof McpClientPermissions; label: string }> = [
  { key: "listSessions", label: "Discover shared sessions" },
  { key: "readTerminal", label: "Read terminal output" },
  { key: "deviceIdentity", label: "Read device identity" },
  { key: "runCommand", label: "Run commands" },
  { key: "listDevices", label: "List authorized saved devices" },
  { key: "openSession", label: "Open approved sessions" },
  { key: "closeSession", label: "Close owned sessions" },
  { key: "reconnectSession", label: "Reconnect owned sessions" },
];

export function defaultMcpClientPermissions(): McpClientPermissions {
  return {
    listSessions: true,
    readTerminal: true,
    deviceIdentity: true,
    runCommand: false,
    listDevices: false,
    openSession: false,
    closeSession: false,
    reconnectSession: false,
  };
}

export function readMcpClientPermissions(elements: {
  listSessions: { checked: boolean };
  readTerminal: { checked: boolean };
  deviceIdentity: { checked: boolean };
  runCommand: { checked: boolean };
  listDevices: { checked: boolean };
  openSession: { checked: boolean };
  closeSession: { checked: boolean };
  reconnectSession: { checked: boolean };
}): McpClientPermissions {
  return {
    listSessions: elements.listSessions.checked,
    readTerminal: elements.readTerminal.checked,
    deviceIdentity: elements.deviceIdentity.checked,
    runCommand: elements.runCommand.checked,
    listDevices: elements.listDevices.checked,
    openSession: elements.openSession.checked,
    closeSession: elements.closeSession.checked,
    reconnectSession: elements.reconnectSession.checked,
  };
}

export function permissionSummary(permissions: McpClientPermissions): string {
  const granted = MCP_CLIENT_PERMISSION_LABELS.filter(({ key }) => permissions[key]).map(({ label }) => label);
  return granted.length ? granted.join(", ") : "No tools";
}

export function tokenNotice(created: McpClientCreated): string {
  return `Token for ${created.client.name} (shown once, copy it now): ${created.token}`;
}

export interface McpClientsDeps {
  status: () => Promise<McpClientsStatus>;
  create: (name: string, permissions: McpClientPermissions) => Promise<McpClientCreated>;
  updatePermissions: (id: string, permissions: McpClientPermissions) => Promise<McpClientsStatus>;
  regenerateToken: (id: string) => Promise<McpClientCreated>;
  revoke: (id: string) => Promise<McpClientsStatus>;
}

type ElementLike = HTMLElement & {
  value: string;
  type: string;
  checked: boolean;
  hidden: boolean;
  disabled: boolean;
  textContent: string | null;
  children: ElementLike[];
  replaceChildren(...nodes: ElementLike[]): void;
  append(...nodes: ElementLike[]): void;
};

function required(id: string): ElementLike {
  const element = document.getElementById(id) as ElementLike | null;
  if (!element) throw new Error(`MCP client settings are missing the #${id} element.`);
  return element;
}

export function bindMcpClients(deps: McpClientsDeps) {
  const nameInput = required("mcp-client-name") as unknown as HTMLInputElement & ElementLike;
  const list = required("mcp-clients-list");
  const statusLine = required("mcp-client-status");
  const secretLine = required("mcp-client-secret");
  const createButton = required("mcp-client-create") as unknown as HTMLButtonElement & ElementLike;
  const permissionInputs = {
    listSessions: required("mcp-client-perm-list-sessions"),
    readTerminal: required("mcp-client-perm-read-terminal"),
    deviceIdentity: required("mcp-client-perm-device-identity"),
    runCommand: required("mcp-client-perm-run-command"),
    listDevices: required("mcp-client-perm-list-devices"),
    openSession: required("mcp-client-perm-open-session"),
    closeSession: required("mcp-client-perm-close-session"),
    reconnectSession: required("mcp-client-perm-reconnect-session"),
  };

  let current: McpClientsStatus = { legacyTokenPresent: false, clients: [] };
  const pendingClients = new Set<string>();

  function setStatus(text: string, error = false): void {
    statusLine.textContent = text;
    statusLine.classList.toggle("form-error", error);
  }

  function showSecret(created: McpClientCreated): void {
    secretLine.hidden = false;
    secretLine.textContent = tokenNotice(created);
  }

  function permissionCheckbox(
    permission: keyof McpClientPermissions,
    client: McpClientView,
    initial: boolean,
    setDisabled: (disabled: boolean) => void,
  ): { label: ElementLike; input: ElementLike } {
    const label = document.createElement("label") as unknown as ElementLike;
    label.className = "checkbox-line";
    const input = document.createElement("input") as unknown as ElementLike;
    input.type = "checkbox";
    input.checked = initial;
    input.disabled = pendingClients.has(client.id);
    input.addEventListener("change", async () => {
      if (pendingClients.has(client.id)) {
        input.checked = current.clients.find((entry) => entry.id === client.id)?.permissions[permission] ?? initial;
        return;
      }
      const latest = current.clients.find((entry) => entry.id === client.id)?.permissions ?? client.permissions;
      const next = { ...latest, [permission]: input.checked };
      pendingClients.add(client.id);
      setDisabled(true);
      try {
        const updated = await deps.updatePermissions(client.id, next);
        pendingClients.delete(client.id);
        current = updated;
        render();
        setStatus(`Updated permissions for ${client.name}.`);
      } catch (reason) {
        pendingClients.delete(client.id);
        input.checked = latest[permission];
        setDisabled(false);
        setStatus(errorMessage(reason), true);
      }
    });
    const text = document.createElement("span") as unknown as ElementLike;
    text.textContent = MCP_CLIENT_PERMISSION_LABELS.find((entry) => entry.key === permission)?.label ?? permission;
    label.append(input, text);
    return { label, input };
  }

  function renderClients(): void {
    list.replaceChildren();
    if (!current.clients.length) {
      const empty = document.createElement("p") as unknown as ElementLike;
      empty.textContent = "No MCP clients. Sessions stay unavailable to MCP until each one is shared and a client authenticates.";
      list.append(empty);
      return;
    }
    for (const client of current.clients) {
      const row = document.createElement("div") as unknown as ElementLike;
      row.className = "mcp-client-row";
      const title = document.createElement("strong") as unknown as ElementLike;
      title.textContent = `${client.name}${client.legacy ? " (default token)" : ""}`;
      const summary = document.createElement("span") as unknown as ElementLike;
      summary.textContent = permissionSummary(client.permissions);
      row.append(title, summary);

      if (!client.legacy) {
        const permissionInputs: ElementLike[] = [];
        const setDisabled = (disabled: boolean): void => {
          for (const entry of permissionInputs) entry.disabled = disabled;
        };
        for (const entry of MCP_CLIENT_PERMISSION_LABELS) {
          const box = permissionCheckbox(entry.key, client, client.permissions[entry.key], setDisabled);
          permissionInputs.push(box.input);
          row.append(box.label);
        }
        const regenerate = document.createElement("button") as unknown as ElementLike;
        regenerate.type = "button";
        regenerate.className = "button small secondary";
        regenerate.textContent = "Regenerate token";
        regenerate.addEventListener("click", async () => {
          regenerate.disabled = true;
          try {
            const created = await deps.regenerateToken(client.id);
            showSecret(created);
            current = await deps.status();
            render();
            setStatus(`Regenerated the token for ${client.name}.`);
          } catch (reason) {
            regenerate.disabled = false;
            setStatus(errorMessage(reason), true);
          }
        });
        const revoke = document.createElement("button") as unknown as ElementLike;
        revoke.type = "button";
        revoke.className = "button small danger";
        revoke.textContent = "Revoke";
        revoke.addEventListener("click", async () => {
          revoke.disabled = true;
          try {
            current = await deps.revoke(client.id);
            render();
            setStatus(`Revoked ${client.name}.`);
          } catch (reason) {
            revoke.disabled = false;
            setStatus(errorMessage(reason), true);
          }
        });
        row.append(regenerate, revoke);
      } else {
        const note = document.createElement("span") as unknown as ElementLike;
        note.textContent = "Rotate this token with Regenerate token above; it keeps the original four tools and cannot manage session lifecycle.";
        row.append(note);
      }
      list.append(row);
    }
  }

  function render(): void {
    renderClients();
  }

  async function refresh(): Promise<void> {
    try {
      current = await deps.status();
      render();
    } catch (reason) {
      setStatus(errorMessage(reason), true);
    }
  }

  createButton.addEventListener("click", async () => {
    const name = nameInput.value.trim();
    if (!name) {
      setStatus("Enter a name for the MCP client.", true);
      return;
    }
    createButton.disabled = true;
    try {
      const created = await deps.create(name, readMcpClientPermissions(permissionInputs));
      showSecret(created);
      nameInput.value = "";
      current = await deps.status();
      render();
      setStatus(`Created ${created.client.name}. Its token is shown once.`);
    } catch (reason) {
      setStatus(errorMessage(reason), true);
    } finally {
      createButton.disabled = false;
    }
  });

  return { refresh, render };
}
