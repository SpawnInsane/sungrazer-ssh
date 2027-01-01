import type { ScopeAssignmentView, ScopeStatusView, SessionShareView } from "./desktop";

export type ShareSurface = "builtin" | "mcp";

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
    deviceSelect.replaceChildren(...options);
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
    setStatus("");
  });

  return { refresh, render, selectedKey };
}

export function errorMessage(reason: unknown): string {
  return reason instanceof Error ? reason.message : String(reason);
}
