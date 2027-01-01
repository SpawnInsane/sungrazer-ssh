import type {
  AgentInstructions,
  AgentPolicySummary,
  AgentProvider,
  AgentProviderDefaults,
  AgentProviderInput,
  AgentProviderModelsDraft,
  AgentProviderProtocol,
  AgentProviderTestDraft,
  AgentStatus,
  AgentTestResult,
} from "./desktop";

export const AGENT_PROVIDER_TYPES: ReadonlyArray<{ value: AgentProviderProtocol; label: string }> = [
  { value: "chat-completions", label: "OpenAI" },
  { value: "messages", label: "Anthropic" },
  { value: "custom-endpoint", label: "Custom provider" },
];

export const AGENT_PROVIDER_PRESETS = [
  { value: "openai", label: "OpenAI", protocol: "chat-completions", defaultKey: "chatCompletions", sessionHeader: null },
  { value: "anthropic", label: "Anthropic", protocol: "messages", defaultKey: "messages", sessionHeader: null },
  { value: "openrouter", label: "OpenRouter", protocol: "chat-completions", defaultKey: "openRouter", sessionHeader: null },
  { value: "opencode-go", label: "OpenCode Go", protocol: "chat-completions", defaultKey: "openCodeGo", sessionHeader: "x-opencode-session" },
] as const;

export type AgentProviderPreset = (typeof AGENT_PROVIDER_PRESETS)[number];

export const AGENT_CUSTOM_PROVIDER_VALUE = "__custom__";

const EMPTY_DEFAULTS: AgentProviderDefaults = {
  chatCompletions: "",
  messages: "",
  openRouter: "",
  openCodeGo: "",
};

export function readAgentProviderProtocol(value: string): AgentProviderProtocol {
  return AGENT_PROVIDER_TYPES.some((entry) => entry.value === value)
    ? (value as AgentProviderProtocol)
    : "chat-completions";
}

export function agentProviderTypeLabel(protocol: AgentProviderProtocol): string {
  return AGENT_PROVIDER_TYPES.find((entry) => entry.value === protocol)?.label ?? "OpenAI";
}

export function agentDefaultBaseUrl(protocol: AgentProviderProtocol, defaults: AgentProviderDefaults): string {
  if (protocol === "chat-completions") return defaults.chatCompletions;
  if (protocol === "messages") return defaults.messages;
  return "";
}

export function presetDefaultBaseUrl(preset: AgentProviderPreset, defaults: AgentProviderDefaults): string {
  return defaults[preset.defaultKey];
}

function normalizedBaseUrl(value: string): string {
  return value.trim().replace(/\/+$/, "");
}

export function findPreset(value: string): AgentProviderPreset | null {
  return AGENT_PROVIDER_PRESETS.find((preset) => preset.value === value) ?? null;
}

/**
 * The profile bound to a preset: the active candidate whose protocol and base
 * URL match the preset defaults, else the candidate labelled with the preset
 * name, else the first matching candidate.
 */
export function resolvePresetProfile(
  status: AgentStatus,
  preset: AgentProviderPreset,
): AgentProvider | null {
  if (preset.protocol !== "chat-completions" && preset.protocol !== "messages") return null;
  const defaultUrl = normalizedBaseUrl(presetDefaultBaseUrl(preset, status.providerDefaults));
  const candidates = status.providers.filter(
    (provider) =>
      provider.protocol === preset.protocol && normalizedBaseUrl(provider.baseUrl) === defaultUrl,
  );
  if (!candidates.length) return null;
  const active = candidates.find((provider) => provider.id === status.active);
  if (active) return active;
  const named = candidates.find((provider) => provider.label === preset.label);
  return named ?? candidates[0];
}

export function resolveBuiltinProfile(
  status: AgentStatus,
  protocol: AgentProviderProtocol,
): AgentProvider | null {
  if (protocol !== "chat-completions" && protocol !== "messages") return null;
  const preset = AGENT_PROVIDER_PRESETS.find(
    (entry) => entry.protocol === protocol && (entry.value === "openai" || entry.value === "anthropic"),
  );
  return preset ? resolvePresetProfile(status, preset) : null;
}

/** The dropdown value that selects a saved profile: preset key or profile id. */
export function agentProviderOptionValue(status: AgentStatus, provider: AgentProvider): string {
  for (const preset of AGENT_PROVIDER_PRESETS) {
    const bound = resolvePresetProfile(status, preset);
    if (bound?.id === provider.id) return preset.value;
  }
  return provider.id;
}

export interface AgentProviderOption {
  value: string;
  label: string;
}

export function agentProviderOptions(status: AgentStatus): AgentProviderOption[] {
  const options: AgentProviderOption[] = [];
  const consumed = new Set<string>();
  for (const preset of AGENT_PROVIDER_PRESETS) {
    const bound = resolvePresetProfile(status, preset);
    if (bound) consumed.add(bound.id);
    const active = bound !== null && bound.id === status.active;
    options.push({ value: preset.value, label: active ? `${preset.label} (active)` : preset.label });
  }
  for (const provider of status.providers) {
    if (provider.protocol !== "custom-endpoint") continue;
    options.push({
      value: provider.id,
      label: provider.id === status.active ? `${provider.label} (active)` : provider.label,
    });
  }
  for (const provider of status.providers) {
    if (provider.protocol === "custom-endpoint" || consumed.has(provider.id)) continue;
    const kind = provider.protocol === "messages" ? "Anthropic" : "OpenAI";
    options.push({ value: provider.id, label: `${provider.label} (${kind})` });
  }
  options.push({ value: AGENT_CUSTOM_PROVIDER_VALUE, label: "Custom provider…" });
  return options;
}

export function agentKeyStateText(hasKey: boolean): string {
  return hasKey ? "API key saved in the OS credential store." : "No API key saved.";
}

export interface AgentProviderFormValues {
  label: string;
  protocol: AgentProviderProtocol;
  baseUrl: string;
  model: string;
  sessionHeader: string | null;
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
    sessionHeader: values.sessionHeader,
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
  if (!policy) {
    return {
      text: "No policy file yet. Create the agent instructions file to enable the AI agent.",
      error: false,
    };
  }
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
  testProvider: (draft: AgentProviderTestDraft) => Promise<AgentTestResult>;
  fetchModels: (draft: AgentProviderModelsDraft) => Promise<string[]>;
  readInstructions: () => Promise<AgentInstructions>;
  writeInstructions: (text: string) => Promise<AgentStatus>;
  createInstructionsTemplate: () => Promise<AgentStatus>;
  openInstructions: () => Promise<null>;
  confirmPendingPolicy: () => Promise<AgentStatus>;
  discardPendingPolicy: () => Promise<AgentStatus>;
  confirm?: (message: string) => boolean;
  /** Called whenever a fresh status arrives, so dependent UI can follow provider changes. */
  onStatusChanged?: (status: AgentStatus) => void;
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
  const nameField = get("agent-name-field");
  const labelInput = get<HTMLInputElement>("agent-provider-label");
  const baseUrlField = get("agent-base-url-field");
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

  const confirm = deps.confirm ?? ((message: string) => window.confirm(message));

  let currentStatus: AgentStatus | null = null;
  let selectedId: string | null = null;
  let currentSelection = "openai";
  let initialized = false;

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
    setActiveButton.disabled = !saved;
    deleteProviderButton.disabled = !saved;
    clearKeyButton.disabled = !saved || !provider?.hasKey;
    saveProviderButton.disabled = false;
  }

  function setCustomFieldsVisible(visible: boolean): void {
    nameField.hidden = !visible;
    baseUrlField.hidden = !visible;
  }

  function renderProviderOptions(status: AgentStatus, selected: string): void {
    const options = agentProviderOptions(status).map((option) => {
      const element = document.createElement("option");
      element.value = option.value;
      element.textContent = option.label;
      return element;
    });
    providerSelect.replaceChildren(...options);
    providerSelect.value = selected;
  }

  function loadSelection(status: AgentStatus, selection: string): void {
    currentSelection = selection;
    providerSelect.value = selection;
    apiKeyInput.value = "";
    modelOptions.replaceChildren();

    const preset = findPreset(selection);
    if (preset) {
      const bound = resolvePresetProfile(status, preset);
      setCustomFieldsVisible(false);
      labelInput.value = bound?.label ?? preset.label;
      baseUrlInput.value = bound?.baseUrl ?? presetDefaultBaseUrl(preset, status.providerDefaults);
      modelInput.value = bound?.model ?? "";
      selectedId = bound?.id ?? null;
      setProviderControls(bound);
      showProviderStatus(bound ? agentKeyStateText(bound.hasKey) : "");
      return;
    }

    if (selection === AGENT_CUSTOM_PROVIDER_VALUE) {
      setCustomFieldsVisible(true);
      labelInput.value = "";
      baseUrlInput.value = "";
      modelInput.value = "";
      selectedId = null;
      setProviderControls(null);
      showProviderStatus("");
      return;
    }

    const provider = status.providers.find((item) => item.id === selection) ?? null;
    if (!provider) {
      loadSelection(status, "openai");
      return;
    }
    selectedId = provider.id;
    setCustomFieldsVisible(provider.protocol === "custom-endpoint");
    labelInput.value = provider.label;
    baseUrlInput.value = provider.baseUrl;
    modelInput.value = provider.model;
    setProviderControls(provider);
    showProviderStatus(agentKeyStateText(provider.hasKey));
  }

  function hasProvider(status: AgentStatus, id: string | null): id is string {
    return Boolean(id && status.providers.some((provider) => provider.id === id));
  }

  /** Current form values as a draft request that works before saving. */
  function draftEndpoint(): AgentProviderTestDraft {
    const defaults = currentStatus?.providerDefaults ?? EMPTY_DEFAULTS;
    const selection = providerSelect.value;
    const saved = selectedId && currentStatus
      ? currentStatus.providers.find((provider) => provider.id === selectedId) ?? null
      : null;
    let protocol: AgentProviderProtocol;
    let baseUrl: string;
    let sessionHeader: string | null;
    const preset = findPreset(selection);
    if (preset) {
      protocol = preset.protocol;
      baseUrl = (saved?.baseUrl.trim() || presetDefaultBaseUrl(preset, defaults)).trim();
      sessionHeader = preset.sessionHeader;
    } else if (selection === AGENT_CUSTOM_PROVIDER_VALUE || saved?.protocol === "custom-endpoint") {
      protocol = "custom-endpoint";
      baseUrl = baseUrlInput.value.trim();
      sessionHeader = saved?.sessionHeader ?? null;
    } else if (saved) {
      protocol = saved.protocol;
      baseUrl = (saved.baseUrl.trim() || agentDefaultBaseUrl(protocol, defaults)).trim();
      sessionHeader = saved.sessionHeader ?? null;
    } else {
      protocol = "chat-completions";
      baseUrl = agentDefaultBaseUrl(protocol, defaults).trim();
      sessionHeader = null;
    }
    return {
      id: selectedId,
      protocol,
      baseUrl,
      model: modelInput.value.trim(),
      sessionHeader,
      apiKey: normalizeAgentKey(apiKeyInput.value),
    };
  }

  function defaultSelection(status: AgentStatus): string {
    const active = status.active ? status.providers.find((provider) => provider.id === status.active) : undefined;
    return active ? agentProviderOptionValue(status, active) : "openai";
  }

  function applyStatus(status: AgentStatus, chosen?: { value: string }): void {
    currentStatus = status;
    const options = agentProviderOptions(status);
    const valid = (value: string): boolean => options.some((option) => option.value === value);
    let target: string;
    if (chosen && valid(chosen.value)) {
      target = chosen.value;
    } else if (!initialized) {
      target = defaultSelection(status);
    } else if (valid(currentSelection)) {
      target = currentSelection;
    } else {
      target = defaultSelection(status);
    }
    initialized = true;
    renderProviderOptions(status, target);
    loadSelection(status, target);
    showPolicyStatus(formatAgentPolicyStatus(status.policy, status.policyError));
    applyPendingPolicy(status);
    deps.onStatusChanged?.(status);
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

  async function refresh(): Promise<void> {
    try {
      const status = await deps.status();
      applyStatus(status);
    } catch (reason) {
      showProviderStatus(errorMessage(reason), true);
    }
    await refreshInstructions();
  }

  providerSelect.addEventListener("change", () => {
    if (!currentStatus) return;
    loadSelection(currentStatus, providerSelect.value);
  });

  saveProviderButton.addEventListener("click", async () => {
    const defaults = currentStatus?.providerDefaults ?? EMPTY_DEFAULTS;
    const selection = providerSelect.value;
    const saved = selectedId && currentStatus
      ? currentStatus.providers.find((provider) => provider.id === selectedId) ?? null
      : null;
    const preset = findPreset(selection);
    const editingCustom = selection === AGENT_CUSTOM_PROVIDER_VALUE
      || (!preset && saved?.protocol === "custom-endpoint");

    let protocol: AgentProviderProtocol;
    let label: string;
    let baseUrl: string;
    let sessionHeader: string | null;
    if (editingCustom) {
      protocol = "custom-endpoint";
      label = labelInput.value.trim();
      baseUrl = baseUrlInput.value.trim();
      sessionHeader = saved?.sessionHeader ?? null;
      if (!baseUrl) {
        showProviderStatus("Enter a base URL for the custom provider.", true);
        return;
      }
    } else if (preset) {
      protocol = preset.protocol;
      label = preset.label;
      baseUrl = saved ? saved.baseUrl.trim() || presetDefaultBaseUrl(preset, defaults).trim() : presetDefaultBaseUrl(preset, defaults).trim();
      sessionHeader = preset.sessionHeader;
    } else if (saved) {
      protocol = saved.protocol;
      label = saved.label;
      baseUrl = saved.baseUrl.trim() || agentDefaultBaseUrl(protocol, defaults);
      sessionHeader = saved.sessionHeader ?? null;
    } else {
      const fallback = AGENT_PROVIDER_PRESETS[0];
      protocol = fallback.protocol;
      label = fallback.label;
      baseUrl = presetDefaultBaseUrl(fallback, defaults).trim();
      sessionHeader = fallback.sessionHeader;
    }

    const profile = buildAgentProviderInput(selectedId, {
      label,
      protocol,
      baseUrl,
      model: modelInput.value,
      sessionHeader,
    });
    const key = normalizeAgentKey(apiKeyInput.value);
    const beforeIds = new Set((currentStatus?.providers ?? []).map((provider) => provider.id));
    try {
      const status = await deps.saveProvider(profile, key);
      apiKeyInput.value = "";
      let savedId: string | null = profile.id;
      if (savedId === null) {
        const created = status.providers.find((provider) => !beforeIds.has(provider.id));
        savedId = created?.id ?? null;
      }
      const savedProvider = savedId
        ? status.providers.find((provider) => provider.id === savedId) ?? null
        : null;
      const chosen = preset
        ? selection
        : savedProvider
          ? agentProviderOptionValue(status, savedProvider)
          : defaultSelection(status);
      applyStatus(status, { value: chosen });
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
    const draft = draftEndpoint();
    if (draft.protocol === "custom-endpoint" && !draft.baseUrl) {
      showProviderStatus("Enter a base URL before testing the connection.", true);
      return;
    }
    if (!draft.model) {
      showProviderStatus("Enter a model before testing the connection.", true);
      return;
    }
    testProviderButton.disabled = true;
    try {
      const result = await deps.testProvider(draft);
      showProviderStatus(`Connected (${result.latencyMs} ms).`);
    } catch (reason) {
      showProviderStatus(errorMessage(reason), true);
    } finally {
      testProviderButton.disabled = false;
    }
  });

  fetchModelsButton.addEventListener("click", async () => {
    const draft = draftEndpoint();
    if (draft.protocol === "custom-endpoint" && !draft.baseUrl) {
      showProviderStatus("Enter a base URL before fetching models.", true);
      return;
    }
    fetchModelsButton.disabled = true;
    try {
      const models = await deps.fetchModels({
        id: draft.id,
        protocol: draft.protocol,
        baseUrl: draft.baseUrl,
        sessionHeader: draft.sessionHeader,
        apiKey: draft.apiKey,
      });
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
    } finally {
      fetchModelsButton.disabled = false;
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

  return { refresh };
}
