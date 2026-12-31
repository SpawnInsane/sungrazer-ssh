import type {
  AgentInstructions,
  AgentPolicySummary,
  AgentProvider,
  AgentProviderDefaults,
  AgentProviderInput,
  AgentProviderProtocol,
  AgentStatus,
  AgentTestResult,
  McpConfigKind,
  McpStatus,
} from "./desktop";

export const AGENT_PROVIDER_TYPES: ReadonlyArray<{ value: AgentProviderProtocol; label: string }> = [
  { value: "chat-completions", label: "Chat completions" },
  { value: "messages", label: "Messages" },
  { value: "custom-endpoint", label: "Custom endpoint" },
];

const EMPTY_DEFAULTS: AgentProviderDefaults = { chatCompletions: "", messages: "" };

export function readAgentProviderProtocol(value: string): AgentProviderProtocol {
  return AGENT_PROVIDER_TYPES.some((entry) => entry.value === value)
    ? (value as AgentProviderProtocol)
    : "chat-completions";
}

export function agentProviderTypeLabel(protocol: AgentProviderProtocol): string {
  return AGENT_PROVIDER_TYPES.find((entry) => entry.value === protocol)?.label ?? "Chat completions";
}

export function agentDefaultBaseUrl(protocol: AgentProviderProtocol, defaults: AgentProviderDefaults): string {
  if (protocol === "chat-completions") return defaults.chatCompletions;
  if (protocol === "messages") return defaults.messages;
  return "";
}

function isKnownDefaultBaseUrl(url: string, defaults: AgentProviderDefaults): boolean {
  const trimmed = url.trim();
  if (!trimmed) return false;
  return AGENT_PROVIDER_TYPES.some((entry) => {
    const candidate = agentDefaultBaseUrl(entry.value, defaults).trim();
    return candidate !== "" && candidate === trimmed;
  });
}

/**
 * The base URL follows the selected profile type only while it is empty or
 * still a default for one of the built-in protocols. A custom endpoint has no
 * default URL, so selecting it clears an empty or default value.
 */
export function switchAgentProviderType(
  previous: AgentProviderProtocol,
  next: AgentProviderProtocol,
  currentUrl: string,
  defaults: AgentProviderDefaults,
): string {
  const trimmed = currentUrl.trim();
  const previousDefault = agentDefaultBaseUrl(previous, defaults).trim();
  const pristine =
    !trimmed ||
    (previousDefault !== "" && trimmed === previousDefault) ||
    isKnownDefaultBaseUrl(trimmed, defaults);
  if (!pristine) return currentUrl;
  return agentDefaultBaseUrl(next, defaults);
}

export function agentKeyStateText(hasKey: boolean): string {
  return hasKey ? "API key saved in the OS credential store." : "No API key saved.";
}

export interface AgentProviderFormValues {
  label: string;
  protocol: AgentProviderProtocol;
  baseUrl: string;
  model: string;
}

export function buildAgentProviderInput(
  id: string | null,
  values: AgentProviderFormValues,
): AgentProviderInput {
  return {
    id,
    label: values.label.trim(),
    protocol: values.protocol,
    baseUrl: values.baseUrl.trim(),
    model: values.model.trim(),
  };
}

/** A blank key field means "leave the saved key alone" on the backend. */
export function normalizeAgentKey(value: string): string | null {
  return value.trim() ? value : null;
}

export interface AgentFormattedPolicyStatus {
  text: string;
  error: boolean;
}

export function formatAgentPolicyStatus(
  policy: AgentPolicySummary | null,
  policyError: string | null,
): AgentFormattedPolicyStatus {
  if (policyError) return { text: policyError, error: true };
  if (!policy) return { text: "", error: false };
  return {
    text: `Policy: ${policy.autonomy} · ${policy.tools.length} tools · ${policy.allow.length} allow, ${policy.ask.length} ask, ${policy.deny.length} deny patterns`,
    error: false,
  };
}

export interface AgentSettingsDeps {
  status: () => Promise<AgentStatus>;
  saveProvider: (profile: AgentProviderInput, key: string | null) => Promise<AgentStatus>;
  deleteProvider: (id: string) => Promise<AgentStatus>;
  setActiveProvider: (id: string) => Promise<AgentStatus>;
  clearKey: (id: string) => Promise<AgentStatus>;
  testProvider: (id: string) => Promise<AgentTestResult>;
  fetchModels: (id: string) => Promise<string[]>;
  readInstructions: () => Promise<AgentInstructions>;
  writeInstructions: (text: string) => Promise<AgentStatus>;
  createInstructionsTemplate: () => Promise<AgentStatus>;
  openInstructions: () => Promise<null>;
  confirmPendingPolicy: () => Promise<AgentStatus>;
  discardPendingPolicy: () => Promise<AgentStatus>;
  mcpStatus: () => Promise<McpStatus>;
  updateMcp: (enabled: boolean, port: number) => Promise<McpStatus>;
  copyMcpConfig: (kind: McpConfigKind) => Promise<void>;
  regenerateMcpToken: () => Promise<McpStatus>;
  confirm?: (message: string) => boolean;
}

export const MCP_PORT_MIN = 1024;
export const MCP_PORT_MAX = 65535;

/** Parse the MCP port field; only whole numbers in 1024-65535 are accepted. */
export function parseMcpPort(value: string): number | null {
  const trimmed = value.trim();
  if (!/^\d+$/.test(trimmed)) return null;
  const port = Number(trimmed);
  if (!Number.isInteger(port) || port < MCP_PORT_MIN || port > MCP_PORT_MAX) return null;
  return port;
}

export function formatMcpStatus(status: McpStatus): AgentFormattedPolicyStatus {
  if (status.running) {
    const url = status.url ?? `http://127.0.0.1:${status.port}`;
    return { text: `Listening on ${url}`, error: false };
  }
  if (status.enabled) {
    if (status.error) return { text: status.error, error: true };
    return { text: "MCP server is not running.", error: false };
  }
  return { text: "MCP server is off.", error: false };
}

export function bindAgentSettings(deps: AgentSettingsDeps) {
  const get = <T extends HTMLElement = HTMLElement>(id: string): T => {
    const element = document.getElementById(id);
    if (!element) {
      throw new Error(`Agent settings are missing the #${id} element.`);
    }
    return element as T;
  };

  const providerSelect = get<HTMLSelectElement>("agent-provider");
  const addProviderButton = get<HTMLButtonElement>("agent-add-provider");
  const labelInput = get<HTMLInputElement>("agent-provider-label");
  const providerType = get<HTMLSelectElement>("agent-provider-type");
  const baseUrlInput = get<HTMLInputElement>("agent-base-url");
  const modelInput = get<HTMLInputElement>("agent-model");
  const modelOptions = get<HTMLDataListElement>("agent-model-options");
  const fetchModelsButton = get<HTMLButtonElement>("agent-fetch-models");
  const apiKeyInput = get<HTMLInputElement>("agent-api-key");
  const clearKeyButton = get<HTMLButtonElement>("agent-clear-key");
  const setActiveButton = get<HTMLButtonElement>("agent-set-active-provider");
  const deleteProviderButton = get<HTMLButtonElement>("agent-delete-provider");
  const saveProviderButton = get<HTMLButtonElement>("agent-save-provider");
  const testProviderButton = get<HTMLButtonElement>("agent-test-provider");
  const providerStatus = get("agent-provider-status");
  const instructionsPath = get("agent-instructions-path");
  const createInstructionsButton = get<HTMLButtonElement>("agent-create-instructions");
  const openInstructionsButton = get<HTMLButtonElement>("agent-open-instructions");
  const reloadInstructionsButton = get<HTMLButtonElement>("agent-reload-instructions");
  const instructionsText = get<HTMLTextAreaElement>("agent-instructions-text");
  const saveInstructionsButton = get<HTMLButtonElement>("agent-save-instructions");
  const policyStatus = get("agent-policy-status");
  const pendingPolicy = get("agent-pending-policy");
  const pendingPolicyChanges = get<HTMLUListElement>("agent-pending-policy-changes");
  const confirmPolicyButton = get<HTMLButtonElement>("agent-confirm-pending-policy");
  const discardPolicyButton = get<HTMLButtonElement>("agent-discard-pending-policy");
  const mcpEnabled = get<HTMLInputElement>("agent-mcp-enabled");
  const mcpPort = get<HTMLInputElement>("agent-mcp-port");
  const mcpSaveButton = get<HTMLButtonElement>("agent-mcp-save");
  const mcpStatusLine = get("agent-mcp-status");
  const mcpCopyHttpButton = get<HTMLButtonElement>("agent-mcp-copy-http");
  const mcpCopyStdioButton = get<HTMLButtonElement>("agent-mcp-copy-stdio");
  const mcpRotateButton = get<HTMLButtonElement>("agent-mcp-rotate");

  const confirm = deps.confirm ?? ((message: string) => window.confirm(message));

  let currentStatus: AgentStatus | null = null;
  let selectedId: string | null = null;
  let initialized = false;
  let currentProtocol: AgentProviderProtocol = "chat-completions";

  function errorMessage(reason: unknown): string {
    return reason instanceof Error ? reason.message : String(reason);
  }

  function showProviderStatus(text: string, isError = false): void {
    providerStatus.textContent = text;
    providerStatus.classList.toggle("form-error", isError);
  }

  function showPolicyStatus(result: AgentFormattedPolicyStatus): void {
    policyStatus.textContent = result.text;
    policyStatus.classList.toggle("form-error", result.error);
  }

  function showMcpStatusText(text: string, isError = false): void {
    mcpStatusLine.textContent = text;
    mcpStatusLine.classList.toggle("form-error", isError);
  }

  function applyMcpStatus(status: McpStatus): void {
    mcpEnabled.checked = status.enabled;
    mcpPort.value = String(status.port);
    const formatted = formatMcpStatus(status);
    showMcpStatusText(formatted.text, formatted.error);
  }

  function applyPendingPolicy(status: AgentStatus): void {
    if (status.pendingPolicy == null) {
      pendingPolicy.hidden = true;
      pendingPolicyChanges.replaceChildren();
      return;
    }
    pendingPolicy.hidden = false;
    const lines = status.pendingPolicyChanges ?? [];
    const items = lines.map((line) => {
      const item = document.createElement("li");
      item.textContent = line;
      return item;
    });
    pendingPolicyChanges.replaceChildren(...items);
  }

  function setPendingButtonsDisabled(disabled: boolean): void {
    confirmPolicyButton.disabled = disabled;
    discardPolicyButton.disabled = disabled;
  }

  function setProviderControls(provider: AgentProvider | null): void {
    const saved = Boolean(provider);
    testProviderButton.disabled = !saved;
    fetchModelsButton.disabled = !saved;
    setActiveButton.disabled = !saved;
    deleteProviderButton.disabled = !saved;
    clearKeyButton.disabled = !saved || !provider?.hasKey;
    saveProviderButton.disabled = false;
  }

  function renderProviderOptions(status: AgentStatus, selected: string | null): void {
    const makeOption = (value: string, label: string): HTMLOptionElement => {
      const option = document.createElement("option");
      option.value = value;
      option.textContent = label;
      return option;
    };
    providerSelect.replaceChildren(makeOption("", "New provider"));
    for (const provider of status.providers) {
      providerSelect.append(
        makeOption(provider.id, provider.id === status.active ? `${provider.label} (active)` : provider.label),
      );
    }
    providerSelect.value = selected ?? "";
  }

  function loadSavedProvider(status: AgentStatus, provider: AgentProvider): void {
    selectedId = provider.id;
    providerSelect.value = provider.id;
    labelInput.value = provider.label;
    providerType.value = provider.protocol;
    currentProtocol = provider.protocol;
    baseUrlInput.value = provider.baseUrl;
    modelInput.value = provider.model;
    apiKeyInput.value = "";
    modelOptions.replaceChildren();
    setProviderControls(provider);
    showProviderStatus(agentKeyStateText(provider.hasKey));
  }

  function resetNewProvider(status: AgentStatus | null): void {
    const defaults = status?.providerDefaults ?? EMPTY_DEFAULTS;
    selectedId = null;
    providerSelect.value = "";
    labelInput.value = "";
    providerType.value = "chat-completions";
    currentProtocol = "chat-completions";
    baseUrlInput.value = defaults.chatCompletions;
    modelInput.value = "";
    apiKeyInput.value = "";
    modelOptions.replaceChildren();
    setProviderControls(null);
    showProviderStatus("");
  }

  function hasProvider(status: AgentStatus, id: string | null): id is string {
    return Boolean(id && status.providers.some((provider) => provider.id === id));
  }

  function applyStatus(status: AgentStatus, chosen?: { id: string | null }): void {
    currentStatus = status;
    let target: string | null;
    if (chosen) {
      target = hasProvider(status, chosen.id) ? chosen.id : null;
    } else if (hasProvider(status, selectedId)) {
      target = selectedId;
    } else if (selectedId !== null) {
      target = hasProvider(status, status.active) ? status.active : (status.providers[0]?.id ?? null);
    } else if (!initialized) {
      target = hasProvider(status, status.active) ? status.active : (status.providers[0]?.id ?? null);
    } else {
      target = null;
    }
    initialized = true;
    renderProviderOptions(status, target);
    const provider = target ? status.providers.find((item) => item.id === target) ?? null : null;
    if (provider) loadSavedProvider(status, provider);
    else resetNewProvider(status);
    showPolicyStatus(formatAgentPolicyStatus(status.policy, status.policyError));
    applyPendingPolicy(status);
  }

  function applyInstructions(instructions: AgentInstructions): void {
    instructionsPath.textContent = instructions.path;
    instructionsText.value = instructions.text;
    instructionsText.disabled = !instructions.exists;
    saveInstructionsButton.disabled = !instructions.exists;
    createInstructionsButton.hidden = instructions.exists;
  }

  async function refreshInstructions(): Promise<void> {
    try {
      const instructions = await deps.readInstructions();
      applyInstructions(instructions);
    } catch (reason) {
      showPolicyStatus({ text: errorMessage(reason), error: true });
    }
  }

  async function refreshMcp(): Promise<void> {
    try {
      const status = await deps.mcpStatus();
      applyMcpStatus(status);
    } catch (reason) {
      showMcpStatusText(errorMessage(reason), true);
    }
  }

  async function refresh(): Promise<void> {
    try {
      const status = await deps.status();
      applyStatus(status);
    } catch (reason) {
      showProviderStatus(errorMessage(reason), true);
    }
    await refreshInstructions();
    await refreshMcp();
  }

  providerSelect.addEventListener("change", () => {
    const value = providerSelect.value || null;
    const provider = value && currentStatus
      ? currentStatus.providers.find((item) => item.id === value) ?? null
      : null;
    if (provider && currentStatus) {
      loadSavedProvider(currentStatus, provider);
    } else {
      resetNewProvider(currentStatus);
    }
  });

  addProviderButton.addEventListener("click", () => {
    resetNewProvider(currentStatus);
  });

  providerType.addEventListener("change", () => {
    const next = readAgentProviderProtocol(providerType.value);
    const defaults = currentStatus?.providerDefaults ?? EMPTY_DEFAULTS;
    baseUrlInput.value = switchAgentProviderType(currentProtocol, next, baseUrlInput.value, defaults);
    currentProtocol = next;
  });

  saveProviderButton.addEventListener("click", async () => {
    const beforeIds = new Set((currentStatus?.providers ?? []).map((provider) => provider.id));
    const profile = buildAgentProviderInput(selectedId, {
      label: labelInput.value,
      protocol: readAgentProviderProtocol(providerType.value),
      baseUrl: baseUrlInput.value,
      model: modelInput.value,
    });
    const key = normalizeAgentKey(apiKeyInput.value);
    try {
      const status = await deps.saveProvider(profile, key);
      apiKeyInput.value = "";
      let createdId: string | null = null;
      if (profile.id === null) {
        const created = status.providers.find((provider) => !beforeIds.has(provider.id));
        if (created) createdId = created.id;
      }
      applyStatus(status, createdId ? { id: createdId } : undefined);
    } catch (reason) {
      showProviderStatus(errorMessage(reason), true);
    }
  });

  clearKeyButton.addEventListener("click", async () => {
    if (!selectedId) return;
    try {
      const status = await deps.clearKey(selectedId);
      applyStatus(status);
    } catch (reason) {
      showProviderStatus(errorMessage(reason), true);
    }
  });

  setActiveButton.addEventListener("click", async () => {
    if (!selectedId) return;
    try {
      const status = await deps.setActiveProvider(selectedId);
      applyStatus(status);
      showProviderStatus("Active provider set.");
    } catch (reason) {
      showProviderStatus(errorMessage(reason), true);
    }
  });

  deleteProviderButton.addEventListener("click", async () => {
    if (!selectedId) return;
    if (!confirm("Remove the provider and its saved API key?")) return;
    try {
      const status = await deps.deleteProvider(selectedId);
      applyStatus(status);
    } catch (reason) {
      showProviderStatus(errorMessage(reason), true);
    }
  });

  testProviderButton.addEventListener("click", async () => {
    if (!selectedId) return;
    try {
      const result = await deps.testProvider(selectedId);
      showProviderStatus(`Connected (${result.latencyMs} ms).`);
    } catch (reason) {
      showProviderStatus(errorMessage(reason), true);
    }
  });

  fetchModelsButton.addEventListener("click", async () => {
    if (!selectedId) return;
    try {
      const models = await deps.fetchModels(selectedId);
      const options = models.map((model) => {
        const option = document.createElement("option");
        option.value = model;
        return option;
      });
      modelOptions.replaceChildren(...options);
      if (!modelInput.value.trim() && models.length > 0) {
        modelInput.value = models[0];
      }
      showProviderStatus(`${models.length} models available.`);
    } catch (reason) {
      showProviderStatus(errorMessage(reason), true);
    }
  });

  createInstructionsButton.addEventListener("click", async () => {
    try {
      await deps.createInstructionsTemplate();
      await refreshInstructions();
    } catch (reason) {
      showPolicyStatus({ text: errorMessage(reason), error: true });
    }
  });

  openInstructionsButton.addEventListener("click", async () => {
    try {
      await deps.openInstructions();
    } catch (reason) {
      showPolicyStatus({ text: errorMessage(reason), error: true });
    }
  });

  reloadInstructionsButton.addEventListener("click", async () => {
    await refreshInstructions();
  });

  confirmPolicyButton.addEventListener("click", async () => {
    setPendingButtonsDisabled(true);
    try {
      const status = await deps.confirmPendingPolicy();
      applyStatus(status);
    } catch (reason) {
      showPolicyStatus({ text: errorMessage(reason), error: true });
    } finally {
      setPendingButtonsDisabled(false);
    }
  });

  discardPolicyButton.addEventListener("click", async () => {
    setPendingButtonsDisabled(true);
    try {
      const status = await deps.discardPendingPolicy();
      applyStatus(status);
    } catch (reason) {
      showPolicyStatus({ text: errorMessage(reason), error: true });
    } finally {
      setPendingButtonsDisabled(false);
    }
  });

  saveInstructionsButton.addEventListener("click", async () => {
    try {
      const status = await deps.writeInstructions(instructionsText.value);
      currentStatus = status;
      instructionsPath.textContent = status.instructionsPath;
      instructionsText.disabled = false;
      saveInstructionsButton.disabled = false;
      createInstructionsButton.hidden = true;
      showPolicyStatus(formatAgentPolicyStatus(status.policy, status.policyError));
    } catch (reason) {
      showPolicyStatus({ text: errorMessage(reason), error: true });
    }
  });

  mcpSaveButton.addEventListener("click", async () => {
    const port = parseMcpPort(mcpPort.value);
    if (port === null) {
      showMcpStatusText(`Enter a port between ${MCP_PORT_MIN} and ${MCP_PORT_MAX}.`, true);
      return;
    }
    mcpSaveButton.disabled = true;
    try {
      const status = await deps.updateMcp(mcpEnabled.checked, port);
      applyMcpStatus(status);
    } catch (reason) {
      showMcpStatusText(errorMessage(reason), true);
    } finally {
      mcpSaveButton.disabled = false;
    }
  });

  mcpCopyHttpButton.addEventListener("click", async () => {
    try {
      await deps.copyMcpConfig("http");
      showMcpStatusText("Copied the HTTP client configuration.");
    } catch (reason) {
      showMcpStatusText(errorMessage(reason), true);
    }
  });

  mcpCopyStdioButton.addEventListener("click", async () => {
    try {
      await deps.copyMcpConfig("stdio");
      showMcpStatusText("Copied the stdio client configuration.");
    } catch (reason) {
      showMcpStatusText(errorMessage(reason), true);
    }
  });

  mcpRotateButton.addEventListener("click", async () => {
    mcpRotateButton.disabled = true;
    try {
      const status = await deps.regenerateMcpToken();
      applyMcpStatus(status);
      showMcpStatusText("Token regenerated. Copy the HTTP client configuration again.");
    } catch (reason) {
      showMcpStatusText(errorMessage(reason), true);
    } finally {
      mcpRotateButton.disabled = false;
    }
  });

  return { refresh };
}
