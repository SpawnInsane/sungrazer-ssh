import { describe, expect, it } from "vitest";
import indexHtml from "../index.html?raw";
import {
  AGENT_CUSTOM_PROVIDER_VALUE,
  AGENT_PROVIDER_PRESETS,
  agentDefaultBaseUrl,
  agentKeyStateText,
  agentProviderOptions,
  agentProviderTypeLabel,
  bindAgentSettings,
  buildAgentProviderInput,
  formatAgentPolicyStatus,
  normalizeAgentKey,
  presetDefaultBaseUrl,
  resolveBuiltinProfile,
  resolvePresetProfile,
  type AgentSettingsDeps,
} from "./agent-settings";
import type {
  AgentInstructions,
  AgentPolicySummary,
  AgentProvider,
  AgentProviderDefaults,
  AgentProviderInput,
  AgentProviderModelsDraft,
  AgentProviderTestDraft,
  AgentStatus,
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
  allow: ["read", "list", "stat", "pwd", "ls", "cat", "echo"],
  ask: ["write", "delete", "run"],
  deny: ["rm -rf", "sudo", "shutdown", "mkfs", "dd", "chmod 777", "curl", "wget"],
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
    pendingPolicy: null,
    pendingPolicyChanges: [],
    ...overrides,
  };
}

function sampleInstructions(overrides: Partial<AgentInstructions> = {}): AgentInstructions {
  return {
    path: "/home/me/.config/sungrazer/agent.md",
    exists: false,
    text: "",
    ...overrides,
  };
}

describe("agent settings helpers", () => {
  it("labels provider types without vendor names", () => {
    expect(agentProviderTypeLabel("chat-completions")).toBe("OpenAI");
    expect(agentProviderTypeLabel("messages")).toBe("Anthropic");
    expect(agentProviderTypeLabel("custom-endpoint")).toBe("Custom provider");
  });

  it("maps a default base URL per profile type", () => {
    expect(agentDefaultBaseUrl("chat-completions", defaults)).toBe("https://chat.example/v1");
    expect(agentDefaultBaseUrl("messages", defaults)).toBe("https://messages.example/v1");
    expect(agentDefaultBaseUrl("custom-endpoint", defaults)).toBe("");
  });

  it("binds built-in providers to the active, canonical, or first profile", () => {
    const first = sampleProvider({ id: "a", label: "First" });
    const second = sampleProvider({ id: "b", label: "OpenAI" });
    const third = sampleProvider({ id: "c", label: "Last" });
    expect(resolveBuiltinProfile(sampleStatus({ providers: [first, second, third] }), "chat-completions")?.id).toBe("b");
    expect(
      resolveBuiltinProfile(sampleStatus({ providers: [first, second, third], active: "c" }), "chat-completions")?.id,
    ).toBe("c");
    expect(resolveBuiltinProfile(sampleStatus({ providers: [first, third] }), "chat-completions")?.id).toBe("a");
    const anthropic = sampleProvider({ id: "m1", label: "Anthropic", protocol: "messages", baseUrl: defaults.messages });
    expect(resolveBuiltinProfile(sampleStatus({ providers: [first, anthropic] }), "messages")?.id).toBe("m1");
    expect(resolveBuiltinProfile(sampleStatus({ providers: [first] }), "messages")).toBeNull();
  });

  it("builds dropdown options with built-ins, custom providers, legacy extras, and the add action", () => {
    const openai = sampleProvider({ id: "p1", label: "OpenAI" });
    const anthropic = sampleProvider({ id: "p2", label: "Anthropic", protocol: "messages", baseUrl: defaults.messages });
    const custom = sampleProvider({ id: "c1", label: "Gateway", protocol: "custom-endpoint", baseUrl: "https://gw/v1" });
    const extra = sampleProvider({ id: "e1", label: "Backup" });
    const options = agentProviderOptions(
      sampleStatus({ providers: [openai, anthropic, custom, extra], active: "c1" }),
    );
    expect(options).toEqual([
      { value: "openai", label: "OpenAI" },
      { value: "anthropic", label: "Anthropic" },
      { value: "openrouter", label: "OpenRouter" },
      { value: "opencode-go", label: "OpenCode Go" },
      { value: "c1", label: "Gateway (active)" },
      { value: "e1", label: "Backup (OpenAI)" },
      { value: AGENT_CUSTOM_PROVIDER_VALUE, label: "Custom provider…" },
    ]);
  });

  it("marks an active built-in profile in the dropdown", () => {
    const openai = sampleProvider({ id: "p1", label: "OpenAI" });
    const options = agentProviderOptions(sampleStatus({ providers: [openai], active: "p1" }));
    expect(options).toEqual([
      { value: "openai", label: "OpenAI (active)" },
      { value: "anthropic", label: "Anthropic" },
      { value: "openrouter", label: "OpenRouter" },
      { value: "opencode-go", label: "OpenCode Go" },
      { value: AGENT_CUSTOM_PROVIDER_VALUE, label: "Custom provider…" },
    ]);
  });

  it("maps form values to a save input and treats a blank key as null", () => {
    expect(
      buildAgentProviderInput("p1", {
        label: "  Gateway  ",
        protocol: "messages",
        baseUrl: "  https://gateway.example/v1  ",
        model: " model-b ",
        sessionHeader: "x-custom-session",
      }),
    ).toEqual({
      id: "p1",
      label: "Gateway",
      protocol: "messages",
      baseUrl: "https://gateway.example/v1",
      model: "model-b",
      sessionHeader: "x-custom-session",
    });
    expect(normalizeAgentKey("")).toBeNull();
    expect(normalizeAgentKey("   ")).toBeNull();
    expect(normalizeAgentKey("sk-secret")).toBe("sk-secret");
  });

  it("formats parsed policies and parser errors", () => {
    expect(formatAgentPolicyStatus(samplePolicy, null)).toEqual({
      text: "Policy: confirm · 2 tools · 7 allow, 3 ask, 8 deny patterns",
      error: false,
    });
    expect(formatAgentPolicyStatus(null, "Line 4: unknown policy key.")).toEqual({
      text: "Line 4: unknown policy key.",
      error: true,
    });
    expect(formatAgentPolicyStatus(null, null)).toEqual({
      text: "No policy file yet. Create the agent instructions file to enable the AI agent.",
      error: false,
    });
  });

  it("states whether an API key is stored", () => {
    expect(agentKeyStateText(true)).toBe("API key saved in the OS credential store.");
    expect(agentKeyStateText(false)).toBe("No API key saved.");
  });
});

const agentElementIds = [
  "agent-provider",
  "agent-name-field",
  "agent-provider-label",
  "agent-base-url-field",
  "agent-base-url",
  "agent-api-key",
  "agent-model",
  "agent-model-options",
  "agent-fetch-models",
  "agent-clear-key",
  "agent-set-active-provider",
  "agent-delete-provider",
  "agent-save-provider",
  "agent-test-provider",
  "agent-provider-status",
  "agent-instructions-path",
  "agent-create-instructions",
  "agent-open-instructions",
  "agent-reload-instructions",
  "agent-instructions-text",
  "agent-save-instructions",
  "agent-policy-status",
  "agent-pending-policy",
  "agent-pending-policy-changes",
  "agent-confirm-pending-policy",
  "agent-discard-pending-policy",
];

describe("agent settings markup contract", () => {
  it("keeps every agent settings element id present and unique in index.html", () => {
    const ids = [...indexHtml.matchAll(/\bid=["']([^"']+)["']/g)].map((match) => match[1]);
    for (const id of agentElementIds) {
      expect(ids.filter((candidate) => candidate === id)).toHaveLength(1);
    }
  });

  it("orders the provider form: Provider, Name, Base URL, API key, Model", () => {
    const ids = [...indexHtml.matchAll(/\bid=["']([^"']+)["']/g)].map((match) => match[1]);
    const order = [
      "agent-provider",
      "agent-name-field",
      "agent-base-url-field",
      "agent-api-key",
      "agent-model",
    ].map((id) => ids.indexOf(id));
    for (const index of order) expect(index).toBeGreaterThan(-1);
    for (let i = 1; i < order.length; i += 1) {
      expect(order[i]).toBeGreaterThan(order[i - 1]);
    }
  });

  it("removes the old provider type and add-provider controls", () => {
    expect(indexHtml).not.toContain("agent-provider-type");
    expect(indexHtml).not.toContain("agent-add-provider");
  });

  it("keeps the MCP controls in their own pane", () => {
    expect(indexHtml).not.toContain("agent-mcp-");
    expect(indexHtml).toContain('id="settings-pane-mcp"');
  });
});

class FakeElement {
  hidden = false;
  disabled = false;
  checked = false;
  textContent = "";
  value = "";
  listeners = new Map<string, Array<(event: unknown) => unknown>>();
  children: FakeElement[] = [];
  private classes = new Set<string>();
  readonly classList = {
    toggle: (name: string, force?: boolean): boolean => {
      const on = force === undefined ? !this.classes.has(name) : force;
      if (on) this.classes.add(name);
      else this.classes.delete(name);
      return on;
    },
    contains: (name: string): boolean => this.classes.has(name),
  };

  constructor(readonly id: string) {}

  addEventListener(type: string, listener: (event: unknown) => unknown): void {
    const handlers = this.listeners.get(type) ?? [];
    handlers.push(listener);
    this.listeners.set(type, handlers);
  }

  async dispatch(type: string, event: unknown = {}): Promise<void> {
    for (const handler of this.listeners.get(type) ?? []) {
      await handler(event);
    }
  }

  append(...nodes: FakeElement[]): void {
    this.children.push(...nodes);
  }

  replaceChildren(...nodes: FakeElement[]): void {
    this.children = [...nodes];
  }
}

function installAgentDom(omitId?: string): Map<string, FakeElement> {
  const elements = new Map<string, FakeElement>();
  for (const id of agentElementIds) {
    if (id === omitId) continue;
    elements.set(id, new FakeElement(id));
  }
  elements.get("agent-provider")!.value = "openai";
  const documentLike = {
    getElementById: (id: string) => elements.get(id) ?? null,
    createElement: (tag: string) => new FakeElement(tag),
  };
  (globalThis as unknown as { document: unknown }).document = documentLike;
  return elements;
}

function testDeps(overrides: Partial<AgentSettingsDeps> = {}): AgentSettingsDeps {
  return {
    status: async () => sampleStatus(),
    saveProvider: async () => sampleStatus(),
    deleteProvider: async () => sampleStatus(),
    setActiveProvider: async () => sampleStatus(),
    clearKey: async () => sampleStatus(),
    testProvider: async () => ({ latencyMs: 42 }),
    fetchModels: async () => [],
    readInstructions: async () => sampleInstructions(),
    writeInstructions: async () => sampleStatus(),
    createInstructionsTemplate: async () => sampleStatus(),
    openInstructions: async () => null,
    confirmPendingPolicy: async () => sampleStatus(),
    discardPendingPolicy: async () => sampleStatus(),
    confirm: () => true,
    ...overrides,
  };
}

function optionPairs(element: FakeElement): Array<[string, string]> {
  return element.children.map((option) => [option.value, option.textContent]);
}

describe("agent settings binding", () => {
  it("names the missing element instead of attaching listeners to null", () => {
    installAgentDom("agent-provider-status");
    expect(() => bindAgentSettings(testDeps())).toThrow(/#agent-provider-status/);
  });

  it("populates the provider dropdown and built-in form from status on first refresh", async () => {
    const elements = installAgentDom();
    const primary = sampleProvider();
    const secondary = sampleProvider({
      id: "p2",
      label: "Secondary",
      protocol: "messages",
      baseUrl: defaults.messages,
      model: "model-b",
      hasKey: false,
    });
    const deps = testDeps({
      status: async () => sampleStatus({ providers: [primary, secondary], active: "p1" }),
      readInstructions: async () =>
        sampleInstructions({ exists: false, path: "/home/me/agent.md", text: "" }),
    });
    const settings = bindAgentSettings(deps);
    await settings.refresh();

    const select = elements.get("agent-provider")!;
    expect(optionPairs(select)).toEqual([
      ["openai", "OpenAI (active)"],
      ["anthropic", "Anthropic"],
      ["openrouter", "OpenRouter"],
      ["opencode-go", "OpenCode Go"],
      [AGENT_CUSTOM_PROVIDER_VALUE, "Custom provider…"],
    ]);
    expect(select.value).toBe("openai");
    expect(elements.get("agent-name-field")!.hidden).toBe(true);
    expect(elements.get("agent-base-url-field")!.hidden).toBe(true);
    expect(elements.get("agent-provider-label")!.value).toBe("Primary");
    expect(elements.get("agent-base-url")!.value).toBe(defaults.chatCompletions);
    expect(elements.get("agent-model")!.value).toBe("model-a");
    expect(elements.get("agent-api-key")!.value).toBe("");
    expect(elements.get("agent-provider-status")!.textContent).toBe(
      "API key saved in the OS credential store.",
    );
    expect(elements.get("agent-test-provider")!.disabled).toBe(false);
    expect(elements.get("agent-fetch-models")!.disabled).toBe(false);
    expect(elements.get("agent-set-active-provider")!.disabled).toBe(false);
    expect(elements.get("agent-delete-provider")!.disabled).toBe(false);
    expect(elements.get("agent-clear-key")!.disabled).toBe(false);
    expect(elements.get("agent-save-provider")!.disabled).toBe(false);
    expect(elements.get("agent-instructions-path")!.textContent).toBe("/home/me/agent.md");
    expect(elements.get("agent-instructions-text")!.value).toBe("");
    expect(elements.get("agent-instructions-text")!.disabled).toBe(true);
    expect(elements.get("agent-save-instructions")!.disabled).toBe(true);
    expect(elements.get("agent-create-instructions")!.hidden).toBe(false);
  });

  it("switches between built-ins and the blank custom provider form", async () => {
    const elements = installAgentDom();
    const openai = sampleProvider({ id: "p1", label: "OpenAI", model: "model-a", hasKey: false });
    const anthropic = sampleProvider({
      id: "p2",
      label: "Anthropic",
      protocol: "messages",
      baseUrl: defaults.messages,
      model: "model-b",
      hasKey: true,
    });
    const deps = testDeps({
      status: async () => sampleStatus({ providers: [openai, anthropic], active: "p1" }),
    });
    const settings = bindAgentSettings(deps);
    await settings.refresh();

    const select = elements.get("agent-provider")!;
    expect(elements.get("agent-clear-key")!.disabled).toBe(true);

    select.value = "anthropic";
    await select.dispatch("change");
    expect(elements.get("agent-name-field")!.hidden).toBe(true);
    expect(elements.get("agent-base-url-field")!.hidden).toBe(true);
    expect(elements.get("agent-model")!.value).toBe("model-b");
    expect(elements.get("agent-provider-status")!.textContent).toBe(
      "API key saved in the OS credential store.",
    );
    expect(elements.get("agent-clear-key")!.disabled).toBe(false);

    select.value = AGENT_CUSTOM_PROVIDER_VALUE;
    await select.dispatch("change");
    expect(elements.get("agent-name-field")!.hidden).toBe(false);
    expect(elements.get("agent-base-url-field")!.hidden).toBe(false);
    expect(elements.get("agent-provider-label")!.value).toBe("");
    expect(elements.get("agent-base-url")!.value).toBe("");
    expect(elements.get("agent-model")!.value).toBe("");
    expect(elements.get("agent-provider-status")!.textContent).toBe("");
    expect(elements.get("agent-test-provider")!.disabled).toBe(false);
    expect(elements.get("agent-fetch-models")!.disabled).toBe(false);
    expect(elements.get("agent-set-active-provider")!.disabled).toBe(true);
    expect(elements.get("agent-delete-provider")!.disabled).toBe(true);
    expect(elements.get("agent-clear-key")!.disabled).toBe(true);
    expect(elements.get("agent-save-provider")!.disabled).toBe(false);
  });

  it("shows a saved custom provider with its name and base URL visible", async () => {
    const elements = installAgentDom();
    const custom = sampleProvider({
      id: "c1",
      label: "Gateway",
      protocol: "custom-endpoint",
      baseUrl: "https://gw.example/v1",
      model: "gw-model",
      hasKey: true,
    });
    const deps = testDeps({
      status: async () => sampleStatus({ providers: [custom], active: "c1" }),
    });
    const settings = bindAgentSettings(deps);
    await settings.refresh();

    const select = elements.get("agent-provider")!;
    expect(select.value).toBe("c1");
    expect(optionPairs(select)).toEqual([
      ["openai", "OpenAI"],
      ["anthropic", "Anthropic"],
      ["openrouter", "OpenRouter"],
      ["opencode-go", "OpenCode Go"],
      ["c1", "Gateway (active)"],
      [AGENT_CUSTOM_PROVIDER_VALUE, "Custom provider…"],
    ]);
    expect(elements.get("agent-name-field")!.hidden).toBe(false);
    expect(elements.get("agent-base-url-field")!.hidden).toBe(false);
    expect(elements.get("agent-provider-label")!.value).toBe("Gateway");
    expect(elements.get("agent-base-url")!.value).toBe("https://gw.example/v1");
    expect(elements.get("agent-model")!.value).toBe("gw-model");
    expect(elements.get("agent-provider-status")!.textContent).toBe(
      "API key saved in the OS credential store.",
    );
    expect(elements.get("agent-clear-key")!.disabled).toBe(false);
    expect(elements.get("agent-test-provider")!.disabled).toBe(false);
    expect(elements.get("agent-set-active-provider")!.disabled).toBe(false);
    expect(elements.get("agent-delete-provider")!.disabled).toBe(false);

    select.value = "c1";
    await select.dispatch("change");
    expect(elements.get("agent-name-field")!.hidden).toBe(false);
  });

  it("lists legacy built-in profiles as extras and preserves label and URL when saving them", async () => {
    const elements = installAgentDom();
    const canonical = sampleProvider({ id: "p1", label: "OpenAI" });
    const legacy = sampleProvider({
      id: "p2",
      label: "Backup gateway",
      baseUrl: "https://backup.example/v1",
      model: "backup-model",
      sessionHeader: "x-legacy-session",
      hasKey: false,
    });
    let savedProfile: unknown = null;
    const deps = testDeps({
      status: async () => sampleStatus({ providers: [canonical, legacy], active: "p1" }),
      saveProvider: async (profile) => {
        savedProfile = profile;
        return sampleStatus({ providers: [canonical, legacy], active: "p1" });
      },
    });
    const settings = bindAgentSettings(deps);
    await settings.refresh();

    const select = elements.get("agent-provider")!;
    expect(optionPairs(select)).toEqual([
      ["openai", "OpenAI (active)"],
      ["anthropic", "Anthropic"],
      ["openrouter", "OpenRouter"],
      ["opencode-go", "OpenCode Go"],
      ["p2", "Backup gateway (OpenAI)"],
      [AGENT_CUSTOM_PROVIDER_VALUE, "Custom provider…"],
    ]);

    select.value = "p2";
    await select.dispatch("change");
    expect(elements.get("agent-name-field")!.hidden).toBe(true);
    expect(elements.get("agent-base-url-field")!.hidden).toBe(true);
    expect(elements.get("agent-model")!.value).toBe("backup-model");
    expect(elements.get("agent-clear-key")!.disabled).toBe(true);

    await elements.get("agent-save-provider")!.dispatch("click");
    expect(savedProfile).toEqual({
      id: "p2",
      label: "Backup gateway",
      protocol: "chat-completions",
      baseUrl: "https://backup.example/v1",
      model: "backup-model",
      sessionHeader: "x-legacy-session",
    });
    expect(select.value).toBe("p2");
  });

  it("saves OpenAI with the built-in default URL while the URL field is hidden", async () => {
    const elements = installAgentDom();
    let savedProfile: unknown = null;
    let savedKey: unknown = "unset";
    const created = sampleProvider({
      id: "p9",
      label: "OpenAI",
      protocol: "chat-completions",
      baseUrl: defaults.chatCompletions,
      model: "model-gpt",
    });
    const deps = testDeps({
      status: async () => sampleStatus(),
      saveProvider: async (profile, key) => {
        savedProfile = profile;
        savedKey = key;
        return sampleStatus({ providers: [created], active: null });
      },
    });
    const settings = bindAgentSettings(deps);
    await settings.refresh();

    expect(elements.get("agent-provider")!.value).toBe("openai");
    expect(elements.get("agent-base-url-field")!.hidden).toBe(true);
    expect(elements.get("agent-provider-status")!.textContent).toBe("");
    elements.get("agent-model")!.value = "model-gpt";
    elements.get("agent-api-key")!.value = "sk-test";
    await elements.get("agent-save-provider")!.dispatch("click");

    expect(savedProfile).toEqual({
      id: null,
      label: "OpenAI",
      protocol: "chat-completions",
      baseUrl: defaults.chatCompletions,
      model: "model-gpt",
      sessionHeader: null,
    });
    expect(savedKey).toBe("sk-test");
    expect(elements.get("agent-api-key")!.value).toBe("");
    expect(elements.get("agent-provider")!.value).toBe("openai");
    expect(elements.get("agent-model")!.value).toBe("model-gpt");
    expect(elements.get("agent-provider-status")!.textContent).toBe(
      "API key saved in the OS credential store.",
    );
  });

  it("saves a bound built-in profile with its canonical label and existing URL", async () => {
    const elements = installAgentDom();
    let savedProfile: unknown = null;
    const existing = sampleProvider({
      id: "p1",
      label: "My deployment",
      baseUrl: defaults.chatCompletions,
    });
    const deps = testDeps({
      status: async () => sampleStatus({ providers: [existing], active: "p1" }),
      saveProvider: async (profile) => {
        savedProfile = profile;
        return sampleStatus({ providers: [existing], active: "p1" });
      },
    });
    const settings = bindAgentSettings(deps);
    await settings.refresh();
    await elements.get("agent-save-provider")!.dispatch("click");

    expect(savedProfile).toEqual({
      id: "p1",
      label: "OpenAI",
      protocol: "chat-completions",
      baseUrl: defaults.chatCompletions,
      model: "model-a",
      sessionHeader: null,
    });
  });

  it("saves Anthropic with the messages protocol and default URL", async () => {
    const elements = installAgentDom();
    let savedProfile: unknown = null;
    const created = sampleProvider({
      id: "m1",
      label: "Anthropic",
      protocol: "messages",
      baseUrl: defaults.messages,
      model: "sample-model-b",
      hasKey: false,
    });
    const deps = testDeps({
      status: async () => sampleStatus(),
      saveProvider: async (profile) => {
        savedProfile = profile;
        return sampleStatus({ providers: [created], active: null });
      },
    });
    const settings = bindAgentSettings(deps);
    await settings.refresh();
    const select = elements.get("agent-provider")!;
    select.value = "anthropic";
    await select.dispatch("change");
    elements.get("agent-model")!.value = "sample-model-b";
    await elements.get("agent-save-provider")!.dispatch("click");

    expect(savedProfile).toEqual({
      id: null,
      label: "Anthropic",
      protocol: "messages",
      baseUrl: defaults.messages,
      model: "sample-model-b",
      sessionHeader: null,
    });
    expect(select.value).toBe("anthropic");
  });

  it("sends a null key when editing a saved built-in with a blank key field", async () => {
    const elements = installAgentDom();
    let savedProfile: unknown = null;
    let savedKey: unknown = "unset";
    const existing = sampleProvider();
    const deps = testDeps({
      status: async () => sampleStatus({ providers: [existing], active: "p1" }),
      saveProvider: async (profile, key) => {
        savedProfile = profile;
        savedKey = key;
        return sampleStatus({ providers: [existing], active: "p1" });
      },
    });
    const settings = bindAgentSettings(deps);
    await settings.refresh();
    await elements.get("agent-save-provider")!.dispatch("click");

    expect(savedProfile).toEqual({
      id: "p1",
      label: "OpenAI",
      protocol: "chat-completions",
      baseUrl: defaults.chatCompletions,
      model: "model-a",
      sessionHeader: null,
    });
    expect(savedKey).toBeNull();
  });

  it("requires a base URL before saving a new custom provider", async () => {
    const elements = installAgentDom();
    let saves = 0;
    const deps = testDeps({
      status: async () => sampleStatus(),
      saveProvider: async () => {
        saves += 1;
        return sampleStatus();
      },
    });
    const settings = bindAgentSettings(deps);
    await settings.refresh();
    const select = elements.get("agent-provider")!;
    select.value = AGENT_CUSTOM_PROVIDER_VALUE;
    await select.dispatch("change");
    elements.get("agent-provider-label")!.value = "Gateway";
    await elements.get("agent-save-provider")!.dispatch("click");

    const status = elements.get("agent-provider-status")!;
    expect(status.textContent).toBe("Enter a base URL for the custom provider.");
    expect(status.classList.contains("form-error")).toBe(true);
    expect(saves).toBe(0);
  });

  it("saves a new custom provider with trimmed fields and selects its new option", async () => {
    const elements = installAgentDom();
    let savedProfile: unknown = null;
    let savedKey: unknown = "unset";
    const created = sampleProvider({
      id: "c9",
      label: "Gateway",
      protocol: "custom-endpoint",
      baseUrl: "https://gw.example/v1",
      model: "gw-model",
      hasKey: true,
    });
    const deps = testDeps({
      status: async () => sampleStatus(),
      saveProvider: async (profile, key) => {
        savedProfile = profile;
        savedKey = key;
        return sampleStatus({ providers: [created], active: null });
      },
    });
    const settings = bindAgentSettings(deps);
    await settings.refresh();
    const select = elements.get("agent-provider")!;
    select.value = AGENT_CUSTOM_PROVIDER_VALUE;
    await select.dispatch("change");
    elements.get("agent-provider-label")!.value = "  Gateway  ";
    elements.get("agent-base-url")!.value = "  https://gw.example/v1  ";
    elements.get("agent-model")!.value = "gw-model";
    elements.get("agent-api-key")!.value = "sk-custom";
    await elements.get("agent-save-provider")!.dispatch("click");

    expect(savedProfile).toEqual({
      id: null,
      label: "Gateway",
      protocol: "custom-endpoint",
      baseUrl: "https://gw.example/v1",
      model: "gw-model",
      sessionHeader: null,
    });
    expect(savedKey).toBe("sk-custom");
    expect(elements.get("agent-api-key")!.value).toBe("");
    expect(select.value).toBe("c9");
    expect(optionPairs(select)).toEqual([
      ["openai", "OpenAI"],
      ["anthropic", "Anthropic"],
      ["openrouter", "OpenRouter"],
      ["opencode-go", "OpenCode Go"],
      ["c9", "Gateway"],
      [AGENT_CUSTOM_PROVIDER_VALUE, "Custom provider…"],
    ]);
    expect(elements.get("agent-name-field")!.hidden).toBe(false);
    expect(elements.get("agent-base-url-field")!.hidden).toBe(false);
    expect(elements.get("agent-provider-label")!.value).toBe("Gateway");
    expect(elements.get("agent-base-url")!.value).toBe("https://gw.example/v1");
    expect(elements.get("agent-provider-status")!.textContent).toBe(
      "API key saved in the OS credential store.",
    );
  });

  it("edits a saved custom provider in place with its trimmed name and URL", async () => {
    const elements = installAgentDom();
    let savedProfile: unknown = null;
    const custom = sampleProvider({
      id: "c1",
      label: "Gateway",
      protocol: "custom-endpoint",
      baseUrl: "https://gw.example/v1",
      model: "gw-model",
      sessionHeader: "x-custom-session",
      hasKey: false,
    });
    const deps = testDeps({
      status: async () => sampleStatus({ providers: [custom], active: "c1" }),
      saveProvider: async (profile) => {
        savedProfile = profile;
        return sampleStatus({
          providers: [{ ...custom, label: profile.label, baseUrl: profile.baseUrl }],
          active: "c1",
        });
      },
    });
    const settings = bindAgentSettings(deps);
    await settings.refresh();
    expect(elements.get("agent-provider")!.value).toBe("c1");
    expect(elements.get("agent-clear-key")!.disabled).toBe(true);
    elements.get("agent-provider-label")!.value = " Renamed ";
    elements.get("agent-base-url")!.value = " https://renamed.example/v1 ";
    await elements.get("agent-save-provider")!.dispatch("click");

    expect(savedProfile).toEqual({
      id: "c1",
      label: "Renamed",
      protocol: "custom-endpoint",
      baseUrl: "https://renamed.example/v1",
      model: "gw-model",
      sessionHeader: "x-custom-session",
    });
    expect(elements.get("agent-provider")!.value).toBe("c1");
    expect(elements.get("agent-provider-label")!.value).toBe("Renamed");
  });

  it("clears a saved key and disables Clear key afterwards", async () => {
    const elements = installAgentDom();
    let clearedId: string | null = null;
    const existing = sampleProvider({ hasKey: true });
    const deps = testDeps({
      status: async () => sampleStatus({ providers: [existing], active: "p1" }),
      clearKey: async (id) => {
        clearedId = id;
        return sampleStatus({ providers: [{ ...existing, hasKey: false }], active: "p1" });
      },
    });
    const settings = bindAgentSettings(deps);
    await settings.refresh();
    await elements.get("agent-clear-key")!.dispatch("click");

    expect(clearedId).toBe("p1");
    expect(elements.get("agent-clear-key")!.disabled).toBe(true);
    expect(elements.get("agent-provider-status")!.textContent).toBe("No API key saved.");
  });

  it("tests the saved provider with its stored key and renders latency or the error", async () => {
    const elements = installAgentDom();
    let testedDraft: AgentProviderTestDraft | null = null;
    const existing = sampleProvider();
    let fail = false;
    const deps = testDeps({
      status: async () => sampleStatus({ providers: [existing], active: "p1" }),
      testProvider: async (draft) => {
        testedDraft = draft;
        if (fail) throw new Error("Endpoint unreachable.");
        return { latencyMs: 123 };
      },
    });
    const settings = bindAgentSettings(deps);
    await settings.refresh();
    await elements.get("agent-test-provider")!.dispatch("click");
    expect(testedDraft).toEqual({
      id: "p1",
      protocol: "chat-completions",
      baseUrl: defaults.chatCompletions,
      model: "model-a",
      sessionHeader: null,
      apiKey: null,
    });
    expect(elements.get("agent-provider-status")!.textContent).toBe("Connected (123 ms).");
    expect(elements.get("agent-test-provider")!.disabled).toBe(false);

    fail = true;
    await elements.get("agent-test-provider")!.dispatch("click");
    const status = elements.get("agent-provider-status")!;
    expect(status.textContent).toBe("Endpoint unreachable.");
    expect(status.classList.contains("form-error")).toBe(true);
    expect(elements.get("agent-test-provider")!.disabled).toBe(false);
  });

  it("requires a model before testing the connection", async () => {
    const elements = installAgentDom();
    let calls = 0;
    const deps = testDeps({
      status: async () => sampleStatus(),
      testProvider: async () => {
        calls += 1;
        return { latencyMs: 1 };
      },
    });
    const settings = bindAgentSettings(deps);
    await settings.refresh();
    await elements.get("agent-test-provider")!.dispatch("click");
    const status = elements.get("agent-provider-status")!;
    expect(calls).toBe(0);
    expect(status.textContent).toBe("Enter a model before testing the connection.");
    expect(status.classList.contains("form-error")).toBe(true);
    expect(elements.get("agent-test-provider")!.disabled).toBe(false);
  });

  it("requires a base URL before testing or fetching for a new custom provider", async () => {
    const elements = installAgentDom();
    let calls = 0;
    const deps = testDeps({
      status: async () => sampleStatus(),
      testProvider: async () => {
        calls += 1;
        return { latencyMs: 1 };
      },
      fetchModels: async () => {
        calls += 1;
        return [];
      },
      setActiveProvider: async () => {
        calls += 1;
        return sampleStatus();
      },
      deleteProvider: async () => {
        calls += 1;
        return sampleStatus();
      },
      clearKey: async () => {
        calls += 1;
        return sampleStatus();
      },
    });
    const settings = bindAgentSettings(deps);
    await settings.refresh();
    const select = elements.get("agent-provider")!;
    select.value = AGENT_CUSTOM_PROVIDER_VALUE;
    await select.dispatch("change");

    await elements.get("agent-test-provider")!.dispatch("click");
    const status = elements.get("agent-provider-status")!;
    expect(status.textContent).toBe("Enter a base URL before testing the connection.");
    expect(status.classList.contains("form-error")).toBe(true);
    await elements.get("agent-fetch-models")!.dispatch("click");
    const fetchStatus = elements.get("agent-provider-status")!;
    expect(fetchStatus.textContent).toBe("Enter a base URL before fetching models.");
    expect(fetchStatus.classList.contains("form-error")).toBe(true);

    await elements.get("agent-set-active-provider")!.dispatch("click");
    await elements.get("agent-delete-provider")!.dispatch("click");
    await elements.get("agent-clear-key")!.dispatch("click");
    expect(calls).toBe(0);
  });

  it("tests and lists models from an unsaved built-in form with the typed key", async () => {
    const elements = installAgentDom();
    const testDrafts: AgentProviderTestDraft[] = [];
    const fetchDrafts: AgentProviderModelsDraft[] = [];
    const deps = testDeps({
      status: async () => sampleStatus(),
      testProvider: async (draft) => {
        testDrafts.push(draft);
        return { latencyMs: 55 };
      },
      fetchModels: async (draft) => {
        fetchDrafts.push(draft);
        return ["model-x", "model-y"];
      },
    });
    const settings = bindAgentSettings(deps);
    await settings.refresh();
    elements.get("agent-api-key")!.value = "sk-typed";
    elements.get("agent-model")!.value = "gpt-x";
    await elements.get("agent-test-provider")!.dispatch("click");
    expect(testDrafts).toEqual([
      {
        id: null,
        protocol: "chat-completions",
        baseUrl: defaults.chatCompletions,
        sessionHeader: null,
        model: "gpt-x",
        apiKey: "sk-typed",
      },
    ]);
    expect(elements.get("agent-provider-status")!.textContent).toBe("Connected (55 ms).");

    elements.get("agent-model")!.value = "";
    await elements.get("agent-fetch-models")!.dispatch("click");
    expect(fetchDrafts).toEqual([
      {
        id: null,
        protocol: "chat-completions",
        baseUrl: defaults.chatCompletions,
        sessionHeader: null,
        apiKey: "sk-typed",
      },
    ]);
    expect(elements.get("agent-model")!.value).toBe("model-x");

    const select = elements.get("agent-provider")!;
    select.value = AGENT_CUSTOM_PROVIDER_VALUE;
    await select.dispatch("change");
    elements.get("agent-provider-label")!.value = "Gateway";
    elements.get("agent-base-url")!.value = " https://gw.example/v1 ";
    elements.get("agent-model")!.value = "gw-model";
    elements.get("agent-api-key")!.value = "sk-gw";
    await elements.get("agent-test-provider")!.dispatch("click");
    expect(testDrafts[1]).toEqual({
      id: null,
      protocol: "custom-endpoint",
      baseUrl: "https://gw.example/v1",
      sessionHeader: null,
      model: "gw-model",
      apiKey: "sk-gw",
    });
    await elements.get("agent-fetch-models")!.dispatch("click");
    expect(fetchDrafts[1]).toEqual({
      id: null,
      protocol: "custom-endpoint",
      baseUrl: "https://gw.example/v1",
      sessionHeader: null,
      apiKey: "sk-gw",
    });
  });

  it("keeps a saved provider's API key across test, fetch and a model change without re-entering it", async () => {
    const elements = installAgentDom();
    const testDrafts: AgentProviderTestDraft[] = [];
    const fetchDrafts: AgentProviderModelsDraft[] = [];
    let savedInput: { profile: AgentProviderInput; key: string | null } | null = null;
    const existing = sampleProvider({ hasKey: true });
    const deps = testDeps({
      status: async () => sampleStatus({ providers: [existing], active: "p1" }),
      testProvider: async (draft) => {
        testDrafts.push(draft);
        return { latencyMs: 10 };
      },
      fetchModels: async (draft) => {
        fetchDrafts.push(draft);
        return ["model-z"];
      },
      saveProvider: async (profile, key) => {
        savedInput = { profile, key };
        return sampleStatus({
          providers: [{ ...existing, model: profile.model }],
          active: "p1",
        });
      },
    });
    const settings = bindAgentSettings(deps);
    await settings.refresh();
    expect(elements.get("agent-api-key")!.value).toBe("");

    elements.get("agent-model")!.value = "model-b";
    await elements.get("agent-test-provider")!.dispatch("click");
    expect(testDrafts).toEqual([
      {
        id: "p1",
        protocol: "chat-completions",
        baseUrl: defaults.chatCompletions,
        sessionHeader: null,
        model: "model-b",
        apiKey: null,
      },
    ]);
    await elements.get("agent-fetch-models")!.dispatch("click");
    expect(fetchDrafts).toEqual([
      {
        id: "p1",
        protocol: "chat-completions",
        baseUrl: defaults.chatCompletions,
        sessionHeader: null,
        apiKey: null,
      },
    ]);
    await elements.get("agent-save-provider")!.dispatch("click");
    expect(savedInput).toEqual({
      profile: {
        id: "p1",
        label: "OpenAI",
        protocol: "chat-completions",
        baseUrl: defaults.chatCompletions,
        sessionHeader: null,
        model: "model-b",
      },
      key: null,
    });
  });

  it("fetches models into the datalist and picks the first when the model is empty", async () => {
    const elements = installAgentDom();
    let fetchedDraft: AgentProviderModelsDraft | null = null;
    const existing = sampleProvider({ model: "" });
    const deps = testDeps({
      status: async () => sampleStatus({ providers: [existing], active: "p1" }),
      fetchModels: async (draft) => {
        fetchedDraft = draft;
        return ["model-a", "model-b"];
      },
    });
    const settings = bindAgentSettings(deps);
    await settings.refresh();
    await elements.get("agent-fetch-models")!.dispatch("click");

    expect(fetchedDraft).toEqual({
      id: "p1",
      protocol: "chat-completions",
      baseUrl: defaults.chatCompletions,
      sessionHeader: null,
      apiKey: null,
    });
    expect(elements.get("agent-model-options")!.children.map((option) => option.value)).toEqual([
      "model-a",
      "model-b",
    ]);
    expect(elements.get("agent-model")!.value).toBe("model-a");
    expect(elements.get("agent-provider-status")!.textContent).toBe("2 models available.");
  });

  it("asks for confirmation before deleting and falls back when the provider is gone", async () => {
    const elements = installAgentDom();
    let deletedId: string | null = null;
    let confirmed = false;
    const messages: string[] = [];
    const existing = sampleProvider();
    const deps = testDeps({
      status: async () => sampleStatus({ providers: [existing], active: "p1" }),
      deleteProvider: async (id) => {
        deletedId = id;
        return sampleStatus({ providers: [], active: null });
      },
      confirm: (message) => {
        messages.push(message);
        return confirmed;
      },
    });
    const settings = bindAgentSettings(deps);
    await settings.refresh();
    await elements.get("agent-delete-provider")!.dispatch("click");
    expect(messages).toEqual(["Remove the provider and its saved API key?"]);
    expect(deletedId).toBeNull();

    confirmed = true;
    await elements.get("agent-delete-provider")!.dispatch("click");
    expect(deletedId).toBe("p1");
    expect(elements.get("agent-provider")!.value).toBe("openai");
    expect(elements.get("agent-delete-provider")!.disabled).toBe(true);
  });

  it("sets the active provider and marks it in the dropdown", async () => {
    const elements = installAgentDom();
    let activatedId: string | null = null;
    const builtin = sampleProvider({ id: "p1", label: "OpenAI" });
    const custom = sampleProvider({
      id: "c1",
      label: "Gateway",
      protocol: "custom-endpoint",
      baseUrl: "https://gw.example/v1",
      hasKey: false,
    });
    const deps = testDeps({
      status: async () => sampleStatus({ providers: [builtin, custom], active: null }),
      setActiveProvider: async (id) => {
        activatedId = id;
        return sampleStatus({ providers: [builtin, custom], active: id });
      },
    });
    const settings = bindAgentSettings(deps);
    await settings.refresh();
    const select = elements.get("agent-provider")!;
    select.value = "c1";
    await select.dispatch("change");
    await elements.get("agent-set-active-provider")!.dispatch("click");

    expect(activatedId).toBe("c1");
    expect(optionPairs(select)).toEqual([
      ["openai", "OpenAI"],
      ["anthropic", "Anthropic"],
      ["openrouter", "OpenRouter"],
      ["opencode-go", "OpenCode Go"],
      ["c1", "Gateway (active)"],
      [AGENT_CUSTOM_PROVIDER_VALUE, "Custom provider…"],
    ]);
    expect(select.value).toBe("c1");
  });

  it("creates the instructions template then loads the new file", async () => {
    const elements = installAgentDom();
    let created = false;
    const deps = testDeps({
      readInstructions: async () =>
        created
          ? sampleInstructions({ exists: true, text: "# Agent instructions" })
          : sampleInstructions(),
      createInstructionsTemplate: async () => {
        created = true;
        return sampleStatus({ instructionsExists: true });
      },
    });
    const settings = bindAgentSettings(deps);
    await settings.refresh();
    expect(elements.get("agent-create-instructions")!.hidden).toBe(false);
    expect(elements.get("agent-instructions-text")!.disabled).toBe(true);

    await elements.get("agent-create-instructions")!.dispatch("click");
    expect(elements.get("agent-create-instructions")!.hidden).toBe(true);
    expect(elements.get("agent-instructions-text")!.disabled).toBe(false);
    expect(elements.get("agent-instructions-text")!.value).toBe("# Agent instructions");
    expect(elements.get("agent-save-instructions")!.disabled).toBe(false);
  });

  it("shows an error when opening the instructions file fails", async () => {
    const elements = installAgentDom();
    const deps = testDeps({
      readInstructions: async () => sampleInstructions({ exists: true, text: "rule" }),
      openInstructions: async () => {
        throw "The instructions file has not been created.";
      },
    });
    const settings = bindAgentSettings(deps);
    await settings.refresh();
    await elements.get("agent-open-instructions")!.dispatch("click");

    const policy = elements.get("agent-policy-status")!;
    expect(policy.textContent).toBe("The instructions file has not been created.");
    expect(policy.classList.contains("form-error")).toBe(true);
  });

  it("reload discards edits and saves the textarea text, keeping it on a validation error", async () => {
    const elements = installAgentDom();
    let reloadedText = "first";
    const written: string[] = [];
    const deps = testDeps({
      readInstructions: async () =>
        sampleInstructions({ exists: true, text: reloadedText }),
      writeInstructions: async (text) => {
        written.push(text);
        if (text.includes("bad")) throw "Line 4: unknown policy key.";
        return sampleStatus({ policy: samplePolicy, instructionsExists: true });
      },
    });
    const settings = bindAgentSettings(deps);
    await settings.refresh();
    expect(elements.get("agent-instructions-text")!.value).toBe("first");

    elements.get("agent-instructions-text")!.value = "edited locally";
    reloadedText = "from disk";
    await elements.get("agent-reload-instructions")!.dispatch("click");
    expect(elements.get("agent-instructions-text")!.value).toBe("from disk");

    elements.get("agent-instructions-text")!.value = "bad line";
    await elements.get("agent-save-instructions")!.dispatch("click");
    expect(written).toEqual(["bad line"]);
    expect(elements.get("agent-instructions-text")!.value).toBe("bad line");
    expect(elements.get("agent-policy-status")!.textContent).toBe("Line 4: unknown policy key.");
    expect(elements.get("agent-policy-status")!.classList.contains("form-error")).toBe(true);

    elements.get("agent-instructions-text")!.value = "good line";
    await elements.get("agent-save-instructions")!.dispatch("click");
    expect(written).toEqual(["bad line", "good line"]);
    expect(elements.get("agent-policy-status")!.textContent).toBe(
      "Policy: confirm · 2 tools · 7 allow, 3 ask, 8 deny patterns",
    );
    expect(elements.get("agent-policy-status")!.classList.contains("form-error")).toBe(false);
  });

  it("hides the pending-policy banner when there is no synced policy waiting", async () => {
    const elements = installAgentDom();
    const banner = elements.get("agent-pending-policy")!;
    banner.hidden = false;
    const changes = elements.get("agent-pending-policy-changes")!;
    changes.append(new FakeElement("li"));
    const deps = testDeps({ status: async () => sampleStatus({ pendingPolicy: null }) });
    const settings = bindAgentSettings(deps);
    await settings.refresh();

    expect(banner.hidden).toBe(true);
    expect(changes.children).toEqual([]);
  });

  it("shows the pending-policy banner with its change lines when a synced policy waits", async () => {
    const elements = installAgentDom();
    const deps = testDeps({
      status: async () => sampleStatus({
        pendingPolicy: "autonomy: observe",
        pendingPolicyChanges: ["autonomy: confirm -> observe", "deny: + rm -rf"],
      }),
    });
    const settings = bindAgentSettings(deps);
    await settings.refresh();

    const banner = elements.get("agent-pending-policy")!;
    expect(banner.hidden).toBe(false);
    const changes = elements.get("agent-pending-policy-changes")!;
    expect(changes.children.map((item) => [item.id, item.textContent])).toEqual([
      ["li", "autonomy: confirm -> observe"],
      ["li", "deny: + rm -rf"],
    ]);
    expect(elements.get("agent-confirm-pending-policy")!.hidden).toBe(false);
    expect(elements.get("agent-discard-pending-policy")!.hidden).toBe(false);

    // A later status with no pending policy clears the list and hides the banner.
    deps.status = async () => sampleStatus({ pendingPolicy: null });
    await settings.refresh();
    expect(banner.hidden).toBe(true);
    expect(changes.children).toEqual([]);
  });

  it("confirms the pending policy, disables buttons while waiting, and re-renders the returned status", async () => {
    const elements = installAgentDom();
    let confirmed = 0;
    let release: (() => void) | null = null;
    const deps = testDeps({
      status: async () => sampleStatus({
        pendingPolicy: "autonomy: observe",
        pendingPolicyChanges: ["autonomy: confirm -> observe"],
      }),
      confirmPendingPolicy: async () => {
        confirmed += 1;
        await new Promise<void>((resolve) => {
          release = resolve;
        });
        return sampleStatus({ pendingPolicy: null, pendingPolicyChanges: [], policy: samplePolicy });
      },
    });
    const settings = bindAgentSettings(deps);
    await settings.refresh();
    expect(elements.get("agent-pending-policy")!.hidden).toBe(false);

    const click = elements.get("agent-confirm-pending-policy")!.dispatch("click");
    expect(elements.get("agent-confirm-pending-policy")!.disabled).toBe(true);
    expect(elements.get("agent-discard-pending-policy")!.disabled).toBe(true);
    release!();
    await click;

    expect(confirmed).toBe(1);
    expect(elements.get("agent-pending-policy")!.hidden).toBe(true);
    expect(elements.get("agent-pending-policy-changes")!.children).toEqual([]);
    expect(elements.get("agent-confirm-pending-policy")!.disabled).toBe(false);
    expect(elements.get("agent-discard-pending-policy")!.disabled).toBe(false);
    expect(elements.get("agent-policy-status")!.textContent).toBe(
      "Policy: confirm · 2 tools · 7 allow, 3 ask, 8 deny patterns",
    );
  });

  it("discards the pending policy and surfaces errors through the policy status", async () => {
    const elements = installAgentDom();
    let discarded = 0;
    let fail = false;
    const deps = testDeps({
      status: async () => sampleStatus({
        pendingPolicy: "autonomy: observe",
        pendingPolicyChanges: ["autonomy: confirm -> observe"],
      }),
      discardPendingPolicy: async () => {
        discarded += 1;
        if (fail) throw new Error("Could not discard the synced policy.");
        return sampleStatus({ pendingPolicy: null, pendingPolicyChanges: [] });
      },
    });
    const settings = bindAgentSettings(deps);
    await settings.refresh();

    await elements.get("agent-discard-pending-policy")!.dispatch("click");
    expect(discarded).toBe(1);
    expect(elements.get("agent-pending-policy")!.hidden).toBe(true);

    fail = true;
    // Restore a pending policy in the UI so the error path is visible.
    await elements.get("agent-reload-instructions")!.dispatch("click");
    deps.status = async () => sampleStatus({ pendingPolicy: "autonomy: observe" });
    await settings.refresh();
    await elements.get("agent-discard-pending-policy")!.dispatch("click");

    const policy = elements.get("agent-policy-status")!;
    expect(policy.textContent).toBe("Could not discard the synced policy.");
    expect(policy.classList.contains("form-error")).toBe(true);
    expect(elements.get("agent-discard-pending-policy")!.disabled).toBe(false);
  });
});

describe("agent provider presets", () => {
  const preset = (value: string) => AGENT_PROVIDER_PRESETS.find((entry) => entry.value === value)!;

  it("resolves OpenAI and OpenRouter separately by base URL and marks the active bound preset", () => {
    const openai = sampleProvider({ id: "o1", label: "OpenAI", baseUrl: defaults.chatCompletions });
    const openrouter = sampleProvider({
      id: "r1",
      label: "OpenRouter",
      baseUrl: `${defaults.openRouter}/`,
    });
    const opencode = sampleProvider({
      id: "g1",
      label: "OpenCode Go",
      baseUrl: defaults.openCodeGo,
    });
    const status = sampleStatus({ providers: [openai, openrouter, opencode], active: "r1" });

    expect(presetDefaultBaseUrl(preset("openrouter"), defaults)).toBe(defaults.openRouter);
    expect(resolvePresetProfile(status, preset("openai"))?.id).toBe("o1");
    expect(resolvePresetProfile(status, preset("openrouter"))?.id).toBe("r1");
    expect(resolvePresetProfile(status, preset("opencode-go"))?.id).toBe("g1");
    expect(agentProviderOptions(status)).toEqual([
      { value: "openai", label: "OpenAI" },
      { value: "anthropic", label: "Anthropic" },
      { value: "openrouter", label: "OpenRouter (active)" },
      { value: "opencode-go", label: "OpenCode Go" },
      { value: AGENT_CUSTOM_PROVIDER_VALUE, label: "Custom provider…" },
    ]);

    const openaiActive = sampleStatus({ providers: [openai, openrouter, opencode], active: "o1" });
    expect(agentProviderOptions(openaiActive)).toEqual([
      { value: "openai", label: "OpenAI (active)" },
      { value: "anthropic", label: "Anthropic" },
      { value: "openrouter", label: "OpenRouter" },
      { value: "opencode-go", label: "OpenCode Go" },
      { value: AGENT_CUSTOM_PROVIDER_VALUE, label: "Custom provider…" },
    ]);
  });

  it("selects OpenRouter without name or URL fields and saves it with the preset default URL", async () => {
    const elements = installAgentDom();
    let savedProfile: unknown = null;
    let savedKey: unknown = "unset";
    const created = sampleProvider({
      id: "r9",
      label: "OpenRouter",
      protocol: "chat-completions",
      baseUrl: defaults.openRouter,
      model: "or-model",
    });
    const deps = testDeps({
      status: async () => sampleStatus(),
      saveProvider: async (profile, key) => {
        savedProfile = profile;
        savedKey = key;
        return sampleStatus({ providers: [created], active: null });
      },
    });
    const settings = bindAgentSettings(deps);
    await settings.refresh();
    const select = elements.get("agent-provider")!;
    select.value = "openrouter";
    await select.dispatch("change");

    expect(elements.get("agent-name-field")!.hidden).toBe(true);
    expect(elements.get("agent-base-url-field")!.hidden).toBe(true);
    expect(elements.get("agent-provider-label")!.value).toBe("OpenRouter");
    expect(elements.get("agent-base-url")!.value).toBe(defaults.openRouter);
    expect(elements.get("agent-model")!.value).toBe("");
    elements.get("agent-model")!.value = "or-model";
    elements.get("agent-api-key")!.value = "sk-or";
    await elements.get("agent-save-provider")!.dispatch("click");

    expect(savedProfile).toEqual({
      id: null,
      label: "OpenRouter",
      protocol: "chat-completions",
      baseUrl: defaults.openRouter,
      model: "or-model",
      sessionHeader: null,
    });
    expect(savedKey).toBe("sk-or");
    expect(select.value).toBe("openrouter");
  });

  it("selects and saves OpenCode Go with its session header", async () => {
    const elements = installAgentDom();
    let savedProfile: unknown = null;
    const created = sampleProvider({
      id: "g9",
      label: "OpenCode Go",
      protocol: "chat-completions",
      baseUrl: defaults.openCodeGo,
      model: "go-model",
    });
    const deps = testDeps({
      status: async () => sampleStatus(),
      saveProvider: async (profile) => {
        savedProfile = profile;
        return sampleStatus({ providers: [created], active: null });
      },
    });
    const settings = bindAgentSettings(deps);
    await settings.refresh();
    const select = elements.get("agent-provider")!;
    select.value = "opencode-go";
    await select.dispatch("change");

    expect(elements.get("agent-name-field")!.hidden).toBe(true);
    expect(elements.get("agent-base-url-field")!.hidden).toBe(true);
    expect(elements.get("agent-provider-label")!.value).toBe("OpenCode Go");
    expect(elements.get("agent-base-url")!.value).toBe(defaults.openCodeGo);
    elements.get("agent-model")!.value = "go-model";
    await elements.get("agent-save-provider")!.dispatch("click");

    expect(savedProfile).toEqual({
      id: null,
      label: "OpenCode Go",
      protocol: "chat-completions",
      baseUrl: defaults.openCodeGo,
      model: "go-model",
      sessionHeader: "x-opencode-session",
    });
    expect(select.value).toBe("opencode-go");
  });

  it("sends the OpenCode Go session header on test connection and model fetches before saving", async () => {
    const elements = installAgentDom();
    const testDrafts: AgentProviderTestDraft[] = [];
    const fetchDrafts: AgentProviderModelsDraft[] = [];
    const deps = testDeps({
      status: async () => sampleStatus(),
      testProvider: async (draft) => {
        testDrafts.push(draft);
        return { latencyMs: 33 };
      },
      fetchModels: async (draft) => {
        fetchDrafts.push(draft);
        return ["go-model"];
      },
    });
    const settings = bindAgentSettings(deps);
    await settings.refresh();
    const select = elements.get("agent-provider")!;
    select.value = "opencode-go";
    await select.dispatch("change");
    elements.get("agent-model")!.value = "go-model";
    elements.get("agent-api-key")!.value = "sk-go";

    await elements.get("agent-test-provider")!.dispatch("click");
    expect(testDrafts).toEqual([
      {
        id: null,
        protocol: "chat-completions",
        baseUrl: defaults.openCodeGo,
        model: "go-model",
        sessionHeader: "x-opencode-session",
        apiKey: "sk-go",
      },
    ]);
    await elements.get("agent-fetch-models")!.dispatch("click");
    expect(fetchDrafts).toEqual([
      {
        id: null,
        protocol: "chat-completions",
        baseUrl: defaults.openCodeGo,
        sessionHeader: "x-opencode-session",
        apiKey: "sk-go",
      },
    ]);
  });

  it("finds the new preset names through settings search", async () => {
    const { filterSettings } = await import("./settings-window");
    for (const query of ["openrouter", "opencode", "opencode go", "open code", "go", "presets"]) {
      const entries = filterSettings(query);
      expect(entries.some((entry) => entry.section.id === "agent")).toBe(true);
    }
  });
});
