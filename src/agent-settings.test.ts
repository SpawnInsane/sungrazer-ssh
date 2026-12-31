import { describe, expect, it } from "vitest";
import {
  agentDefaultBaseUrl,
  agentKeyStateText,
  agentProviderTypeLabel,
  bindAgentSettings,
  buildAgentProviderInput,
  formatAgentPolicyStatus,
  normalizeAgentKey,
  switchAgentProviderType,
  type AgentSettingsDeps,
} from "./agent-settings";
import type {
  AgentInstructions,
  AgentPolicySummary,
  AgentProvider,
  AgentProviderDefaults,
  AgentStatus,
} from "./desktop";

const defaults: AgentProviderDefaults = {
  chatCompletions: "https://chat.example/v1",
  messages: "https://messages.example/v1",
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
    expect(agentProviderTypeLabel("chat-completions")).toBe("Chat completions");
    expect(agentProviderTypeLabel("messages")).toBe("Messages");
    expect(agentProviderTypeLabel("custom-endpoint")).toBe("Custom endpoint");
  });

  it("maps a default base URL per profile type", () => {
    expect(agentDefaultBaseUrl("chat-completions", defaults)).toBe("https://chat.example/v1");
    expect(agentDefaultBaseUrl("messages", defaults)).toBe("https://messages.example/v1");
    expect(agentDefaultBaseUrl("custom-endpoint", defaults)).toBe("");
  });

  it("switches base URLs only when the field is empty or still a default", () => {
    expect(switchAgentProviderType("chat-completions", "messages", "", defaults)).toBe(
      "https://messages.example/v1",
    );
    expect(
      switchAgentProviderType("chat-completions", "messages", defaults.chatCompletions, defaults),
    ).toBe("https://messages.example/v1");
    expect(
      switchAgentProviderType("messages", "chat-completions", defaults.messages, defaults),
    ).toBe("https://chat.example/v1");
    expect(
      switchAgentProviderType(
        "chat-completions",
        "messages",
        "https://gateway.internal/v1",
        defaults,
      ),
    ).toBe("https://gateway.internal/v1");
    expect(
      switchAgentProviderType(
        "chat-completions",
        "custom-endpoint",
        defaults.chatCompletions,
        defaults,
      ),
    ).toBe("");
    expect(
      switchAgentProviderType("messages", "custom-endpoint", "", defaults),
    ).toBe("");
  });

  it("maps form values to a save input and treats a blank key as null", () => {
    expect(
      buildAgentProviderInput("p1", {
        label: "  Gateway  ",
        protocol: "messages",
        baseUrl: "  https://gateway.example/v1  ",
        model: " model-b ",
      }),
    ).toEqual({
      id: "p1",
      label: "Gateway",
      protocol: "messages",
      baseUrl: "https://gateway.example/v1",
      model: "model-b",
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
    expect(formatAgentPolicyStatus(null, null)).toEqual({ text: "", error: false });
  });

  it("states whether an API key is stored", () => {
    expect(agentKeyStateText(true)).toBe("API key saved in the OS credential store.");
    expect(agentKeyStateText(false)).toBe("No API key saved.");
  });
});

const agentElementIds = [
  "agent-provider",
  "agent-add-provider",
  "agent-provider-label",
  "agent-provider-type",
  "agent-base-url",
  "agent-model",
  "agent-model-options",
  "agent-fetch-models",
  "agent-api-key",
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

class FakeElement {
  hidden = false;
  disabled = false;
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
  elements.get("agent-provider-type")!.value = "chat-completions";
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

describe("agent settings binding", () => {
  it("names the missing element instead of attaching listeners to null", () => {
    installAgentDom("agent-provider-status");
    expect(() => bindAgentSettings(testDeps())).toThrow(/#agent-provider-status/);
  });

  it("populates the provider select and form from status on first refresh", async () => {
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
    expect(select.children.map((option) => [option.value, option.textContent])).toEqual([
      ["", "New provider"],
      ["p1", "Primary (active)"],
      ["p2", "Secondary"],
    ]);
    expect(select.value).toBe("p1");
    expect(elements.get("agent-provider-label")!.value).toBe("Primary");
    expect(elements.get("agent-provider-type")!.value).toBe("chat-completions");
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
    expect(elements.get("agent-instructions-path")!.textContent).toBe("/home/me/agent.md");
    expect(elements.get("agent-instructions-text")!.value).toBe("");
    expect(elements.get("agent-instructions-text")!.disabled).toBe(true);
    expect(elements.get("agent-save-instructions")!.disabled).toBe(true);
    expect(elements.get("agent-create-instructions")!.hidden).toBe(false);
  });

  it("resets to a new profile with the default URL on Add provider and disables saved-only actions", async () => {
    const elements = installAgentDom();
    const deps = testDeps({
      status: async () => sampleStatus({ providers: [sampleProvider()], active: "p1" }),
    });
    const settings = bindAgentSettings(deps);
    await settings.refresh();
    await elements.get("agent-add-provider")!.dispatch("click");

    expect(elements.get("agent-provider")!.value).toBe("");
    expect(elements.get("agent-provider-label")!.value).toBe("");
    expect(elements.get("agent-provider-type")!.value).toBe("chat-completions");
    expect(elements.get("agent-base-url")!.value).toBe(defaults.chatCompletions);
    expect(elements.get("agent-model")!.value).toBe("");
    expect(elements.get("agent-api-key")!.value).toBe("");
    expect(elements.get("agent-test-provider")!.disabled).toBe(true);
    expect(elements.get("agent-fetch-models")!.disabled).toBe(true);
    expect(elements.get("agent-set-active-provider")!.disabled).toBe(true);
    expect(elements.get("agent-delete-provider")!.disabled).toBe(true);
    expect(elements.get("agent-clear-key")!.disabled).toBe(true);
  });

  it("swaps the base URL when the profile type changes from a default", async () => {
    const elements = installAgentDom();
    const deps = testDeps({ status: async () => sampleStatus() });
    const settings = bindAgentSettings(deps);
    await settings.refresh();
    expect(elements.get("agent-base-url")!.value).toBe(defaults.chatCompletions);

    elements.get("agent-provider-type")!.value = "messages";
    await elements.get("agent-provider-type")!.dispatch("change");
    expect(elements.get("agent-base-url")!.value).toBe(defaults.messages);

    elements.get("agent-provider-type")!.value = "custom-endpoint";
    await elements.get("agent-provider-type")!.dispatch("change");
    expect(elements.get("agent-base-url")!.value).toBe("");
  });

  it("saves a new provider with id null and the typed key, then clears the key field", async () => {
    const elements = installAgentDom();
    let savedProfile: unknown = null;
    let savedKey: unknown = "unset";
    const created = sampleProvider({ id: "p9", label: "Gateway", protocol: "messages", model: "model-b" });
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

    elements.get("agent-provider-label")!.value = "Gateway";
    elements.get("agent-provider-type")!.value = "messages";
    await elements.get("agent-provider-type")!.dispatch("change");
    elements.get("agent-model")!.value = "model-b";
    elements.get("agent-api-key")!.value = "sk-test";
    await elements.get("agent-save-provider")!.dispatch("click");

    expect(savedProfile).toEqual({
      id: null,
      label: "Gateway",
      protocol: "messages",
      baseUrl: defaults.messages,
      model: "model-b",
    });
    expect(savedKey).toBe("sk-test");
    expect(elements.get("agent-api-key")!.value).toBe("");
    expect(elements.get("agent-provider")!.value).toBe("p9");
    expect(elements.get("agent-provider-label")!.value).toBe("Gateway");
  });

  it("sends a null key when editing a saved provider with a blank key field", async () => {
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
    elements.get("agent-provider-label")!.value = "Renamed";
    await elements.get("agent-save-provider")!.dispatch("click");

    expect(savedProfile).toEqual({
      id: "p1",
      label: "Renamed",
      protocol: "chat-completions",
      baseUrl: defaults.chatCompletions,
      model: "model-a",
    });
    expect(savedKey).toBeNull();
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

  it("tests the selected provider and renders latency or the error", async () => {
    const elements = installAgentDom();
    let testedId: string | null = null;
    const existing = sampleProvider();
    let fail = false;
    const deps = testDeps({
      status: async () => sampleStatus({ providers: [existing], active: "p1" }),
      testProvider: async (id) => {
        testedId = id;
        if (fail) throw new Error("Endpoint unreachable.");
        return { latencyMs: 123 };
      },
    });
    const settings = bindAgentSettings(deps);
    await settings.refresh();
    await elements.get("agent-test-provider")!.dispatch("click");
    expect(testedId).toBe("p1");
    expect(elements.get("agent-provider-status")!.textContent).toBe("Connected (123 ms).");

    fail = true;
    await elements.get("agent-test-provider")!.dispatch("click");
    const status = elements.get("agent-provider-status")!;
    expect(status.textContent).toBe("Endpoint unreachable.");
    expect(status.classList.contains("form-error")).toBe(true);
  });

  it("fetches models into the datalist and picks the first when the model is empty", async () => {
    const elements = installAgentDom();
    let fetchedId: string | null = null;
    const existing = sampleProvider({ model: "" });
    const deps = testDeps({
      status: async () => sampleStatus({ providers: [existing], active: "p1" }),
      fetchModels: async (id) => {
        fetchedId = id;
        return ["model-a", "model-b"];
      },
    });
    const settings = bindAgentSettings(deps);
    await settings.refresh();
    await elements.get("agent-fetch-models")!.dispatch("click");

    expect(fetchedId).toBe("p1");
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
    expect(elements.get("agent-provider")!.value).toBe("");
    expect(elements.get("agent-delete-provider")!.disabled).toBe(true);
  });

  it("sets the active provider and marks it in the select", async () => {
    const elements = installAgentDom();
    let activatedId: string | null = null;
    const p1 = sampleProvider({ id: "p1", label: "Primary" });
    const p2 = sampleProvider({ id: "p2", label: "Secondary", hasKey: false });
    const deps = testDeps({
      status: async () => sampleStatus({ providers: [p1, p2], active: null }),
      setActiveProvider: async (id) => {
        activatedId = id;
        return sampleStatus({ providers: [p1, p2], active: id });
      },
    });
    const settings = bindAgentSettings(deps);
    await settings.refresh();
    elements.get("agent-provider")!.value = "p2";
    await elements.get("agent-provider")!.dispatch("change");
    await elements.get("agent-set-active-provider")!.dispatch("click");

    expect(activatedId).toBe("p2");
    expect(elements.get("agent-provider")!.children.map((option) => option.textContent)).toEqual([
      "New provider",
      "Primary",
      "Secondary (active)",
    ]);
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
