import type { ScopeAssignmentView, ScopeStatusView, SessionShareView } from "./desktop";

export type ShareSurface = "builtin" | "mcp";
type ScopePermission = "allow" | "ask" | "deny";

/** Editable `connections` section inside a local device or folder policy. */
export interface ScopeConnectionGrant {
  listDevices: ScopePermission;
  openSession: ScopePermission;
  closeSession: ScopePermission;
  reconnectSession: ScopePermission;
  maxConcurrentSessions: string;
}

export const SCOPE_CONNECTION_ACTIONS = [
  ["listDevices", "list_devices"],
  ["openSession", "open_session"],
  ["closeSession", "close_session"],
  ["reconnectSession", "reconnect_session"],
] as const;

export const SCOPE_CONNECTION_CONTROL_IDS = [
  "scope-connections-enabled",
  "scope-connections-list-devices",
  "scope-connections-open-session",
  "scope-connections-close-session",
  "scope-connections-reconnect-session",
  "scope-connections-max-concurrent",
] as const;

function scopePermission(raw: string | undefined): ScopePermission {
  return raw === "allow" || raw === "ask" || raw === "deny" ? raw : "deny";
}

/** Read the optional `connections` block of a local policy. Returns null when absent. */
export function parseScopeConnections(policy: string): ScopeConnectionGrant | null {
  const open = /^[ \t]*---[ \t]*(?:\r?\n|$)/.exec(policy);
  if (!open) return null;
  const rest = policy.slice(open[0].length);
  const close = /^[ \t]*---[ \t]*(?:\r?\n|$)/m.exec(rest);
  if (!close) return null;
  const lines = rest.slice(0, close.index).split(/\r?\n/);
  const start = lines.findIndex((line) => /^connections:\s*(?:#.*)?$/.test(line.trimEnd()));
  if (start === -1) return null;
  const grant: ScopeConnectionGrant = {
    listDevices: "deny",
    openSession: "deny",
    closeSession: "deny",
    reconnectSession: "deny",
    maxConcurrentSessions: "1",
  };
  for (const line of lines.slice(start + 1)) {
    if (line.trim() !== "" && !/^\s/.test(line)) break;
    const match = /^\s+([a-z_]+):\s*(.*?)\s*(?:#.*)?$/.exec(line);
    if (!match) continue;
    const [, key, raw] = match;
    const value = raw.replace(/^['"]|['"]$/g, "");
    if (key === "list_devices") grant.listDevices = scopePermission(value);
    else if (key === "open_session") grant.openSession = scopePermission(value);
    else if (key === "close_session") grant.closeSession = scopePermission(value);
    else if (key === "reconnect_session") grant.reconnectSession = scopePermission(value);
    else if (key === "max_concurrent_sessions" && /^\d+$/.test(value)) {
      grant.maxConcurrentSessions = value;
    }
  }
  return grant;
}

/**
 * Replace (or remove, when `grant` is null) the top-level `connections` block
 * in a local policy while leaving every other line and the Markdown body as
 * written. Documents without frontmatter are returned unchanged.
 */
export function writeScopeConnections(policy: string, grant: ScopeConnectionGrant | null): string {
  const open = /^[ \t]*---[ \t]*(?:\r?\n|$)/.exec(policy);
  if (!open) return policy;
  const rest = policy.slice(open[0].length);
  const close = /^[ \t]*---[ \t]*(?:\r?\n|$)/m.exec(rest);
  if (!close) return policy;
  const frontmatter = rest.slice(0, close.index);
  const body = rest.slice(close.index + close[0].length);
  const lines = frontmatter.split(/\r?\n/);
  if (lines.length > 0 && lines[lines.length - 1] === "") lines.pop();
  const kept: string[] = [];
  let skipping = false;
  for (const line of lines) {
    const topLevel = line.trim() !== "" && !/^\s/.test(line);
    if (/^connections:\s*(?:#.*)?$/.test(line.trimEnd())) {
      skipping = true;
      continue;
    }
    if (skipping && (topLevel || line.trim() === "")) {
      // Blank lines and the next top-level key end the section; keep both.
      skipping = false;
    }
    if (!skipping) kept.push(line);
  }
  const block: string[] = [];
  if (grant) {
    const max = grant.maxConcurrentSessions.trim();
    block.push(
      "connections:",
      `  list_devices: ${grant.listDevices}`,
      `  open_session: ${grant.openSession}`,
      `  close_session: ${grant.closeSession}`,
      `  reconnect_session: ${grant.reconnectSession}`,
      `  max_concurrent_sessions: ${/^\d+$/.test(max) ? max : "1"}`,
      "  agent_owned_only: true",
    );
  }
  const merged = [...kept, ...block];
  return `---\n${merged.length > 0 ? `${merged.join("\n")}\n` : ""}---\n${body}`;
}

/** Canonical device scope key matching the Rust normalizer. */
export function scopeKeyForDevice(id: string): string {
  return `device:${id.trim()}`;
}

/** Canonical folder scope key; trims path segments and rejects empty ones. */
export function scopeKeyForFolder(raw: string): string | null {
  const parts = raw.split("/").map((part) => part.trim());
  if (!parts.length || parts.some((part) => !part || part === "." || part === "..")) return null;
  return `folder:${parts.join("/")}`;
}

/** Human label for a canonical scope key. */
export function scopeTargetLabel(key: string): string {
  if (key.startsWith("device:")) return `Device ${key.slice("device:".length)}`;
  if (key.startsWith("folder:")) return `Folder ${key.slice("folder:".length)}`;
  return key;
}

/** One-line validity summary for an assignment in the settings list. */
export function formatScopeAssignment(assignment: ScopeAssignmentView): string {
  if (assignment.error) return `Invalid policy: ${assignment.error}`;
  if (!assignment.report) return "Policy could not be read.";
  return "Valid local policy — only restricts the global agent.md policy.";
}

/** Returns the next independent share state for one session. */
export function toggleSessionShare(
  current: Pick<SessionShareView, "builtin" | "mcp">,
  surface: ShareSurface,
  value: boolean,
): Pick<SessionShareView, "builtin" | "mcp"> {
  return surface === "builtin"
    ? { builtin: value, mcp: current.mcp }
    : { builtin: current.builtin, mcp: value };
}

export interface SessionShareControlsDeps {
  load: () => Promise<SessionShareView[]>;
  save: (sessionId: string, builtin: boolean, mcp: boolean) => Promise<SessionShareView>;
  onError: (message: string) => void;
  onSettled?: () => void;
}

export interface SessionShareControls {
  /** Mark shares stale until the next load succeeds. */
  prepare(): void;
  refresh(): Promise<void>;
  append(row: HTMLElement, session: { id?: string | null; name: string }): void;
}

/**
 * Bind the Built-in AI and MCP share checkboxes for one session row. Both
 * controls stay disabled until shares load and while a save is in flight, and
 * saves are built from the latest optimistic state so rapid toggles serialize.
 */
export function bindSessionShareControls(deps: SessionShareControlsDeps): SessionShareControls {
  const shares = new Map<string, SessionShareView>();
  const pending = new Set<string>();
  let loaded = false;

  async function refresh(): Promise<void> {
    try {
      const list = await deps.load();
      shares.clear();
      for (const share of list) shares.set(share.id, share);
      loaded = true;
    } catch (reason) {
      deps.onError(errorMessage(reason));
    }
  }

  function append(row: HTMLElement, session: { id?: string | null; name: string }): void {
    const sessionId = session.id;
    if (!sessionId) return;
    const current = shares.get(sessionId) ?? { id: sessionId, name: session.name, builtin: false, mcp: false };
    const entries: Array<{ surface: ShareSurface; input: HTMLInputElement }> = [];
    const syncInputs = (): void => {
      const latest = shares.get(sessionId);
      const disabled = !loaded || pending.has(sessionId);
      for (const entry of entries) {
        entry.input.checked = latest ? latest[entry.surface] : false;
        entry.input.disabled = disabled;
      }
    };
    for (const surface of ["builtin", "mcp"] as ShareSurface[]) {
      const label = document.createElement("label");
      label.className = "checkbox-line managed-share";
      const input = document.createElement("input");
      input.type = "checkbox";
      input.checked = current[surface];
      input.disabled = !loaded || pending.has(sessionId);
      input.setAttribute(
        "aria-label",
        surface === "builtin"
          ? `Share ${session.name} with the built-in AI agent`
          : `Share ${session.name} with MCP`,
      );
      input.addEventListener("change", async () => {
        if (!loaded || pending.has(sessionId)) {
          syncInputs();
          return;
        }
        const before = shares.get(sessionId) ?? current;
        const next = toggleSessionShare(before, surface, input.checked);
        shares.set(sessionId, { ...before, id: sessionId, name: session.name, ...next });
        pending.add(sessionId);
        for (const entry of entries) entry.input.disabled = true;
        try {
          const saved = await deps.save(sessionId, next.builtin, next.mcp);
          shares.set(sessionId, saved);
        } catch (reason) {
          shares.set(sessionId, before);
          deps.onError(errorMessage(reason));
        } finally {
          pending.delete(sessionId);
          syncInputs();
          deps.onSettled?.();
        }
      });
      const text = document.createElement("span");
      text.textContent = surface === "builtin" ? "Built-in AI" : "MCP";
      label.append(input, text);
      row.append(label);
      entries.push({ surface, input });
    }
  }

  return {
    prepare() {
      loaded = false;
    },
    refresh,
    append,
  };
}

export interface AgentScopeDeps {
  status: () => Promise<ScopeStatusView>;
  save: (key: string, policy: string) => Promise<ScopeStatusView>;
  remove: (key: string) => Promise<ScopeStatusView>;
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
  if (!element) throw new Error(`AI access settings are missing the #${id} element.`);
  return element;
}

export function bindAgentScope(deps: AgentScopeDeps) {
  const kind = required("scope-target-kind") as unknown as HTMLSelectElement & ElementLike;
  const deviceSelect = required("scope-device-select") as unknown as HTMLSelectElement & ElementLike;
  const deviceField = required("scope-device-field");
  const folderField = required("scope-folder-field");
  const folderInput = required("scope-folder-input") as unknown as HTMLInputElement & ElementLike;
  const policyText = required("scope-policy-text") as unknown as HTMLTextAreaElement & ElementLike;
  const saveButton = required("scope-save") as unknown as HTMLButtonElement & ElementLike;
  const clearButton = required("scope-clear") as unknown as HTMLButtonElement & ElementLike;
  const statusLine = required("scope-status");
  const globalLine = required("scope-global-status");
  const list = required("scope-assignments");
  const grantEnabled = required("scope-connections-enabled");
  const grantListDevices = required("scope-connections-list-devices");
  const grantOpenSession = required("scope-connections-open-session");
  const grantCloseSession = required("scope-connections-close-session");
  const grantReconnectSession = required("scope-connections-reconnect-session");
  const grantMaxConcurrent = required("scope-connections-max-concurrent");

  function readGrantControls(): ScopeConnectionGrant {
    return {
      listDevices: grantListDevices.value as ScopeConnectionGrant["listDevices"],
      openSession: grantOpenSession.value as ScopeConnectionGrant["openSession"],
      closeSession: grantCloseSession.value as ScopeConnectionGrant["closeSession"],
      reconnectSession: grantReconnectSession.value as ScopeConnectionGrant["reconnectSession"],
      maxConcurrentSessions: grantMaxConcurrent.value,
    };
  }

  function renderGrantControls(grant: ScopeConnectionGrant | null): void {
    grantEnabled.checked = grant !== null;
    grantListDevices.value = grant?.listDevices ?? "deny";
    grantOpenSession.value = grant?.openSession ?? "deny";
    grantCloseSession.value = grant?.closeSession ?? "deny";
    grantReconnectSession.value = grant?.reconnectSession ?? "deny";
    grantMaxConcurrent.value = grant?.maxConcurrentSessions ?? "1";
  }

  function syncGrantFromPolicy(): void {
    renderGrantControls(parseScopeConnections(policyText.value));
  }

  function writeGrantToPolicy(): void {
    const grant = grantEnabled.checked ? readGrantControls() : null;
    const next = writeScopeConnections(policyText.value, grant);
    if (next !== policyText.value) policyText.value = next;
  }

  for (const control of [
    grantEnabled,
    grantListDevices,
    grantOpenSession,
    grantCloseSession,
    grantReconnectSession,
    grantMaxConcurrent,
  ]) {
    control.addEventListener("change", writeGrantToPolicy);
    control.addEventListener("input", writeGrantToPolicy);
  }
  policyText.addEventListener("input", syncGrantFromPolicy);
  policyText.addEventListener("change", syncGrantFromPolicy);

  let current: ScopeStatusView = { global: null, globalError: null, assignments: [], devices: [], folders: [] };
  let selectedAssignment = "";

  function selectedKey(): string | null {
    if (kind.value === "folder") return scopeKeyForFolder(folderInput.value);
    return deviceSelect.value ? scopeKeyForDevice(deviceSelect.value) : null;
  }

  function setStatus(text: string, error = false): void {
    statusLine.textContent = text;
    statusLine.classList.toggle("form-error", error);
  }

  function renderTargets(): void {
    const deviceMode = kind.value !== "folder";
    deviceField.hidden = !deviceMode;
    folderField.hidden = deviceMode;
    const folders = current.folders.length
      ? current.folders
      : current.assignments
          .filter((item) => item.kind === "folder")
          .map((item) => item.key.slice("folder:".length));
    const options: ElementLike[] = [];
    for (const device of current.devices) {
      const option = document.createElement("option") as unknown as ElementLike;
      option.value = device.id;
      option.textContent = device.folder ? `${device.folder} / ${device.name}` : device.name;
      options.push(option);
    }
    const previousDevice = deviceSelect.value;
    deviceSelect.replaceChildren(...options);
    deviceSelect.value = current.devices.some((device) => device.id === previousDevice)
      ? previousDevice
      : (current.devices[0]?.id ?? "");
    const dataList = document.getElementById("scope-folder-options");
    if (dataList) {
      const entries: ElementLike[] = folders.map((folder) => {
        const option = document.createElement("option") as unknown as ElementLike;
        option.value = folder;
        return option;
      });
      dataList.replaceChildren(...entries);
    }
  }

  function selectAssignment(assignment: ScopeAssignmentView): void {
    selectedAssignment = assignment.key;
    policyText.value = assignment.policy;
    if (assignment.kind === "folder") {
      kind.value = "folder";
      folderInput.value = assignment.key.slice("folder:".length);
    } else {
      kind.value = "device";
      deviceSelect.value = assignment.key.slice("device:".length);
    }
    renderTargets();
    syncGrantFromPolicy();
    setStatus(`Editing ${scopeTargetLabel(assignment.key)}. Saving replaces that policy.`);
  }

  function renderAssignments(): void {
    list.replaceChildren();
    if (!current.assignments.length) {
      const empty = document.createElement("p") as unknown as ElementLike;
      empty.textContent = "No device or folder policies. Every session follows agent.md.";
      list.append(empty);
      return;
    }
    for (const assignment of current.assignments) {
      const row = document.createElement("div") as unknown as ElementLike;
      row.className = "scope-assignment-row";
      const title = document.createElement("strong") as unknown as ElementLike;
      title.textContent = scopeTargetLabel(assignment.key);
      const summary = document.createElement("span") as unknown as ElementLike;
      summary.textContent = formatScopeAssignment(assignment);
      if (assignment.error) summary.classList.add("form-error");
      const edit = document.createElement("button") as unknown as ElementLike;
      edit.type = "button";
      edit.className = "button small secondary";
      edit.textContent = "Edit";
      edit.addEventListener("click", () => selectAssignment(assignment));
      const remove = document.createElement("button") as unknown as ElementLike;
      remove.type = "button";
      remove.className = "button small danger";
      remove.textContent = "Delete";
      remove.addEventListener("click", async () => {
        remove.disabled = true;
        try {
          current = await deps.remove(assignment.key);
          if (selectedAssignment === assignment.key) selectedAssignment = "";
          render();
          setStatus(`Removed the policy for ${scopeTargetLabel(assignment.key)}.`);
        } catch (reason) {
          remove.disabled = false;
          setStatus(errorMessage(reason), true);
        }
      });
      row.append(title, summary, edit, remove);
      list.append(row);
    }
  }

  function render(): void {
    renderTargets();
    syncGrantFromPolicy();
    renderAssignments();
    if (current.globalError) {
      globalLine.textContent = `Global agent.md could not be read: ${current.globalError}`;
      globalLine.classList.add("form-error");
    } else if (current.global) {
      globalLine.textContent = "A global agent.md policy is active. Device and folder policies can only add restrictions.";
      globalLine.classList.remove("form-error");
    } else {
      globalLine.textContent = "No global agent.md yet. Scoped policies stay local and never replace the global policy.";
      globalLine.classList.remove("form-error");
    }
  }

  async function refresh(): Promise<void> {
    try {
      current = await deps.status();
      render();
    } catch (reason) {
      setStatus(errorMessage(reason), true);
    }
  }

  kind.addEventListener("change", renderTargets);
  saveButton.addEventListener("click", async () => {
    const key = selectedKey();
    if (!key) {
      setStatus("Choose a device or enter a folder path.", true);
      return;
    }
    if (!policyText.value.trim()) {
      setStatus("Paste or write a policy for this device or folder.", true);
      return;
    }
    saveButton.disabled = true;
    try {
      current = await deps.save(key, policyText.value);
      selectedAssignment = "";
      render();
      setStatus(`Saved the restricted policy for ${scopeTargetLabel(key)}.`);
    } catch (reason) {
      setStatus(errorMessage(reason), true);
    } finally {
      saveButton.disabled = false;
    }
  });
  clearButton.addEventListener("click", () => {
    selectedAssignment = "";
    policyText.value = "";
    renderGrantControls(null);
    setStatus("");
  });

  renderGrantControls(null);
  return { refresh, render, selectedKey };
}

export function errorMessage(reason: unknown): string {
  return reason instanceof Error ? reason.message : String(reason);
}
