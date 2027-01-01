import { describe, expect, it } from "vitest";
import indexHtml from "../index.html?raw";
import {
  agentBudgetElementIds,
  bindAgentBudgetControls,
  confirmBudgetIncreaseMessage,
  spendStatusAccessibility,
  type AgentBudgetDeps,
} from "./agent-budget-controls";
import type { AgentSpendScope, AgentSpendSettings, AgentSpendView } from "./agent-budget";
import type { AgentUsageTotals } from "./desktop";

function totals(overrides: Partial<AgentUsageTotals> = {}): AgentUsageTotals {
  return {
    requests: 0,
    tools: 0,
    inputTokens: null,
    outputTokens: null,
    cachedTokens: null,
    costUsd: null,
    estimated: false,
    ...overrides,
  };
}

function spendView(overrides: Partial<AgentSpendView> = {}): AgentSpendView {
  return {
    profileId: "p1",
    paused: false,
    criticalConfirm: false,
    blocked: false,
    blockCode: null,
    blockMessage: null,
    needsConfirmation: false,
    confirmationMessage: null,
    limits: {
      requestsPerTurn: null,
      tokensPerTurn: null,
      costPerTurn: null,
      costPerConversation: null,
      costPerDay: 1,
      costPerMonth: null,
    },
    turn: totals(),
    conversation: totals(),
    day: totals(),
    month: totals(),
    warnings: [],
    pendingRequests: 0,
    increases: [],
    ...overrides,
  };
}

const budgetElementIds = [
  "agent-budget",
  "agent-budget-status",
  "agent-budget-pause",
  "agent-budget-settings",
  "agent-budget-settings-status",
  "agent-budget-paused",
  "agent-budget-critical-confirm",
  "agent-budget-scope",
  "agent-budget-amount",
  "agent-budget-amount-hint",
  "agent-budget-increase",
  "agent-budget-warnings",
  "agent-budget-increases",
];

class FakeElement {
  hidden = false;
  disabled = false;
  checked = false;
  type = "";
  textContent = "";
  innerHTML = "";
  value = "";
  placeholder = "";
  className = "";
  focused = false;
  parent: FakeElement | null = null;
  readonly dataset: Record<string, string> = {};
  readonly children: FakeElement[] = [];
  readonly attributes = new Map<string, string>();
  readonly listeners = new Map<string, Array<(event: unknown) => unknown>>();
  private classes = new Set<string>();

  constructor(readonly tagOrId: string) {}

  readonly classList = {
    toggle: (name: string, force?: boolean): boolean => {
      const on = force === undefined ? !this.classes.has(name) : force;
      if (on) this.classes.add(name);
      else this.classes.delete(name);
      return on;
    },
    contains: (name: string): boolean => this.classes.has(name),
  };

  addEventListener(type: string, listener: (event: unknown) => unknown): void {
    const handlers = this.listeners.get(type) ?? [];
    handlers.push(listener);
    this.listeners.set(type, handlers);
  }

  async dispatch(type: string, event: Record<string, unknown> = {}): Promise<void> {
    const evt = { preventDefault: () => undefined, ...event };
    for (const handler of this.listeners.get(type) ?? []) {
      await handler(evt);
    }
  }

  append(...nodes: FakeElement[]): void {
    for (const node of nodes) node.parent = this;
    this.children.push(...nodes);
  }

  replaceChildren(...nodes: FakeElement[]): void {
    for (const child of this.children) child.parent = null;
    this.children.length = 0;
    for (const node of nodes) node.parent = this;
    this.children.push(...nodes);
  }

  setAttribute(name: string, value: string): void {
    this.attributes.set(name, value);
  }

  getAttribute(name: string): string | null {
    return this.attributes.get(name) ?? null;
  }

  focus(): void {
    this.focused = true;
  }
}

function installBudgetDom(omitId?: string): Map<string, FakeElement> {
  const elements = new Map<string, FakeElement>();
  for (const id of budgetElementIds) {
    if (id === omitId) continue;
    const element = new FakeElement(id);
    elements.set(id, element);
  }
  const documentLike = {
    getElementById: (id: string) => elements.get(id) ?? null,
    createElement: (tag: string) => new FakeElement(tag),
  };
  (globalThis as unknown as { document: unknown }).document = documentLike;
  return elements;
}

function testDeps(overrides: Partial<AgentBudgetDeps> = {}): AgentBudgetDeps {
  return {
    status: async () => spendView(),
    setPaused: async (paused) => ({ paused, criticalConfirm: false }),
    setCriticalConfirm: async (criticalConfirm) => ({ paused: false, criticalConfirm }),
    increase: async () => spendView(),
    confirm: () => true,
    activeSessionId: () => "s1",
    ...overrides,
  };
}

function flush(): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, 0));
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

describe("agent budget controls pure helpers", () => {
  it("uses assertive alerts for blocks and critical or exhausted warnings only", () => {
    expect(spendStatusAccessibility(null)).toEqual({ role: "status", live: "polite" });
    expect(spendStatusAccessibility(spendView())).toEqual({ role: "status", live: "polite" });
    expect(spendStatusAccessibility(spendView({ paused: true }))).toEqual({
      role: "status",
      live: "polite",
    });
    expect(spendStatusAccessibility(spendView(), true)).toEqual({
      role: "alert",
      live: "assertive",
    });
    expect(spendStatusAccessibility(spendView({ blocked: true }))).toEqual({
      role: "alert",
      live: "assertive",
    });
    const critical = {
      code: "remaining_percent",
      scope: "day",
      message: "Low day budget.",
      remainingPercent: 5,
      remainingUsd: 0.05,
      thresholdPercent: 10,
      thresholdUsd: null,
      estimated: false,
      critical: true,
      exhausted: false,
    };
    expect(spendStatusAccessibility(spendView({ warnings: [critical] }))).toEqual({
      role: "alert",
      live: "assertive",
    });
    expect(
      spendStatusAccessibility(spendView({ warnings: [{ ...critical, critical: false }] })),
    ).toEqual({ role: "status", live: "polite" });
  });

  it("describes the scope and formatted amount in the increase confirmation", () => {
    expect(confirmBudgetIncreaseMessage("cost_per_day", 0.5)).toContain("cost per day");
    expect(confirmBudgetIncreaseMessage("cost_per_day", 0.5)).toContain("$0.50");
    expect(confirmBudgetIncreaseMessage("requests_per_turn", 5)).toContain("requests per turn");
    expect(confirmBudgetIncreaseMessage("requests_per_turn", 5)).toContain("5");
    expect(confirmBudgetIncreaseMessage("cost_per_day", 0.5)).toContain("current window");
  });
});

describe("agent budget markup contract", () => {
  it("keeps every budget control id present and unique in index.html", () => {
    expect([...agentBudgetElementIds]).toEqual(budgetElementIds);
    const ids = [...indexHtml.matchAll(/\bid=["']([^"']+)["']/g)].map((match) => match[1]);
    for (const id of budgetElementIds) {
      expect(ids.filter((candidate) => candidate === id)).toHaveLength(1);
    }
  });
});

describe("agent budget DOM binding", () => {
  it("names the missing element instead of attaching listeners to null", () => {
    installBudgetDom("agent-budget-scope");
    expect(() => bindAgentBudgetControls(testDeps())).toThrow(/#agent-budget-scope/);
  });

  it("populates scopes, renders accessible status, warnings and increases", async () => {
    const elements = installBudgetDom();
    const warning = {
      code: "remaining_percent",
      scope: "day",
      message: "Day budget 20% remaining.",
      remainingPercent: 20,
      remainingUsd: 0.2,
      thresholdPercent: 20,
      thresholdUsd: null,
      estimated: true,
      critical: true,
      exhausted: false,
    };
    const handle = bindAgentBudgetControls(
      testDeps({
        status: async () =>
          spendView({
            warnings: [warning],
            increases: [
              {
                id: "i1",
                scope: "cost_per_day",
                amount: 0.5,
                window: "day",
                createdAtMs: 1,
              },
            ],
          }),
      }),
    );

    const scope = elements.get("agent-budget-scope")!;
    expect(scope.children.map((option) => option.value)).toEqual([
      "requests_per_turn",
      "tokens_per_turn",
      "cost_per_turn",
      "cost_per_conversation",
      "cost_per_day",
      "cost_per_month",
    ]);
    expect(scope.value).toBe("requests_per_turn");
    expect(elements.get("agent-budget-amount")!.placeholder).toBe("5");
    expect(elements.get("agent-budget-amount-hint")!.textContent).toContain("whole number");

    scope.value = "cost_per_day";
    await scope.dispatch("change");
    expect(elements.get("agent-budget-amount")!.placeholder).toBe("0.50");
    expect(elements.get("agent-budget-amount-hint")!.textContent).toContain("dollars");

    await handle.refresh();
    const status = elements.get("agent-budget-status")!;
    const settingsStatus = elements.get("agent-budget-settings-status")!;
    expect(status.textContent).toBe("Day budget 20% remaining.");
    expect(status.getAttribute("role")).toBe("alert");
    expect(status.getAttribute("aria-live")).toBe("assertive");
    expect(status.getAttribute("aria-atomic")).toBe("true");
    expect(settingsStatus.textContent).toBe(status.textContent);
    expect(settingsStatus.getAttribute("role")).toBe("alert");
    expect(elements.get("agent-budget-warnings")!.children[0].textContent).toBe(
      "Day budget 20% remaining. (estimated)",
    );
    expect(elements.get("agent-budget-warnings")!.children[0].className).toBe(
      "agent-budget-warning critical",
    );
    expect(elements.get("agent-budget-increases")!.children[0].textContent).toContain("$0.50");
    expect(handle.currentView()?.day.requests).toBe(0);
  });

  it("toggles pause from the dock button and settings checkbox and announces the result", async () => {
    const elements = installBudgetDom();
    const pausedCalls: boolean[] = [];
    let current = spendView();
    const handle = bindAgentBudgetControls(
      testDeps({
        activeSessionId: () => "s1",
        status: async () => current,
        setPaused: async (paused) => {
          pausedCalls.push(paused);
          current = { ...current, paused };
          return { paused, criticalConfirm: current.criticalConfirm };
        },
      }),
    );
    await handle.refresh();
    const pauseButton = elements.get("agent-budget-pause")!;
    const pausedCheckbox = elements.get("agent-budget-paused")!;
    expect(pausedCheckbox.checked).toBe(false);
    expect(pauseButton.getAttribute("aria-pressed")).toBe("false");
    expect(pauseButton.textContent).toBe("Pause agent");

    await pauseButton.dispatch("click");
    await flush();
    expect(pausedCalls).toEqual([true]);
    expect(pauseButton.getAttribute("aria-pressed")).toBe("true");
    expect(pauseButton.textContent).toBe("Resume agent");
    expect(pauseButton.getAttribute("aria-label")).toContain("Resume");
    expect(pausedCheckbox.checked).toBe(true);
    expect(elements.get("agent-budget-status")!.textContent).toContain("paused");
    expect(elements.get("agent-budget-settings-status")!.textContent).toBe(
      elements.get("agent-budget-status")!.textContent,
    );

    pausedCheckbox.checked = false;
    await pausedCheckbox.dispatch("change");
    await flush();
    expect(pausedCalls).toEqual([true, false]);
    expect(pausedCheckbox.checked).toBe(false);
    expect(pauseButton.textContent).toBe("Pause agent");
  });

  it("reverts a failed pause toggle and reports the error in the live status", async () => {
    const elements = installBudgetDom();
    const handle = bindAgentBudgetControls(
      testDeps({
        status: async () => spendView({ paused: true }),
        setPaused: async () => {
          throw new Error("Pause storage is unavailable.");
        },
      }),
    );
    await handle.refresh();
    const pauseButton = elements.get("agent-budget-pause")!;
    expect(pauseButton.getAttribute("aria-pressed")).toBe("true");

    await pauseButton.dispatch("click");
    await flush();
    expect(elements.get("agent-budget-status")!.textContent).toBe("Pause storage is unavailable.");
    expect(elements.get("agent-budget-status")!.getAttribute("role")).toBe("alert");
    expect(elements.get("agent-budget-paused")!.checked).toBe(true);
    expect(pauseButton.getAttribute("aria-pressed")).toBe("true");
  });

  it("toggles critical confirmation and updates the status summary", async () => {
    const elements = installBudgetDom();
    const calls: boolean[] = [];
    let current = spendView();
    const handle = bindAgentBudgetControls(
      testDeps({
        status: async () => current,
        setCriticalConfirm: async (enabled) => {
          calls.push(enabled);
          current = { ...current, criticalConfirm: enabled };
          return { paused: current.paused, criticalConfirm: enabled };
        },
      }),
    );
    await handle.refresh();
    const checkbox = elements.get("agent-budget-critical-confirm")!;
    expect(checkbox.checked).toBe(false);

    checkbox.checked = true;
    await checkbox.dispatch("change");
    await flush();
    expect(calls).toEqual([true]);
    expect(checkbox.checked).toBe(true);
    expect(elements.get("agent-budget-status")!.textContent).toContain("Critical budget warnings");
  });

  it("validates before asking for increase confirmation and only sends confirmed increases", async () => {
    const elements = installBudgetDom();
    const confirms: string[] = [];
    const increases: Array<[string | null, AgentSpendScope, number, boolean]> = [];
    const handle = bindAgentBudgetControls(
      testDeps({
        status: async () => spendView(),
        confirm: (message) => {
          confirms.push(message);
          return true;
        },
        increase: async (sessionId, scope, amount, confirm) => {
          increases.push([sessionId, scope, amount, confirm]);
          return spendView({
            limits: {
              requestsPerTurn: null,
              tokensPerTurn: null,
              costPerTurn: null,
              costPerConversation: null,
              costPerDay: 1.5,
              costPerMonth: null,
            },
            increases: [
              { id: "i1", scope, amount, window: "day", createdAtMs: 1 },
            ],
          });
        },
      }),
    );
    await handle.refresh();
    const scope = elements.get("agent-budget-scope")!;
    const amount = elements.get("agent-budget-amount")!;
    const button = elements.get("agent-budget-increase")!;
    scope.value = "cost_per_day";

    amount.value = "abc";
    await button.dispatch("click");
    expect(confirms).toEqual([]);
    expect(increases).toEqual([]);
    expect(amount.getAttribute("aria-invalid")).toBe("true");
    expect(elements.get("agent-budget-status")!.textContent).toBe("Enter a dollar amount such as 0.50.");
    expect(elements.get("agent-budget-status")!.getAttribute("role")).toBe("alert");

    amount.value = "0.5";
    await button.dispatch("click");
    await flush();
    expect(confirms).toHaveLength(1);
    expect(confirms[0]).toContain("cost per day");
    expect(confirms[0]).toContain("$0.50");
    expect(increases).toEqual([["s1", "cost_per_day", 0.5, true]]);
    expect(amount.value).toBe("");
    expect(elements.get("agent-budget-status")!.textContent).toBe(
      "Increased cost per day by $0.5000.",
    );
    expect(elements.get("agent-budget-increases")!.children[0].textContent).toContain("$0.50");
    expect(handle.currentView()?.limits.costPerDay).toBe(1.5);
  });

  it("cancels an increase without calling the backend when confirmation is declined", async () => {
    const elements = installBudgetDom();
    const increases: unknown[] = [];
    const handle = bindAgentBudgetControls(
      testDeps({
        status: async () => spendView(),
        confirm: () => false,
        increase: async (...args) => {
          increases.push(args);
          return spendView();
        },
      }),
    );
    await handle.refresh();
    elements.get("agent-budget-scope")!.value = "requests_per_turn";
    elements.get("agent-budget-amount")!.value = "5";
    await elements.get("agent-budget-increase")!.dispatch("click");
    await flush();
    expect(increases).toEqual([]);
    expect(elements.get("agent-budget-status")!.textContent).toBe("Budget increase cancelled.");
    expect(elements.get("agent-budget-amount")!.value).toBe("5");
  });

  it("reports status load failures and refreshes with the active session id", async () => {
    const elements = installBudgetDom();
    const seen: Array<string | null> = [];
    let active = "s1";
    const handle = bindAgentBudgetControls(
      testDeps({
        activeSessionId: () => active,
        status: async (sessionId) => {
          seen.push(sessionId);
          if (seen.length === 2) throw new Error("Spending status is unavailable.");
          return spendView();
        },
      }),
    );
    await handle.refresh();
    expect(seen).toEqual(["s1"]);
    active = "s2";
    handle.sessionChanged("s2");
    await flush();
    expect(seen).toEqual(["s1", "s2"]);
    expect(elements.get("agent-budget-status")!.textContent).toBe(
      "Could not load spending status: Spending status is unavailable.",
    );
    expect(elements.get("agent-budget-settings-status")!.textContent).toBe(
      "Could not load spending status: Spending status is unavailable.",
    );

    let settingsRefreshed = false;
    const refreshed = bindAgentBudgetControls(
      testDeps({
        activeSessionId: () => {
          settingsRefreshed = true;
          return "s9";
        },
        status: async () => spendView(),
      }),
    );
    await refreshed.refresh();
    expect(settingsRefreshed).toBe(true);
    expect(refreshed.currentView()?.profileId).toBe("p1");
  });

  it("clears stale session state when a status load fails", async () => {
    const elements = installBudgetDom();
    let fail = false;
    const handle = bindAgentBudgetControls(
      testDeps({
        status: async () => {
          if (fail) throw new Error("Status offline.");
          return spendView({
            paused: true,
            warnings: [
              {
                code: "remaining_percent",
                scope: "day",
                message: "Day budget low.",
                remainingPercent: 20,
                remainingUsd: 0.2,
                thresholdPercent: 20,
                thresholdUsd: null,
                estimated: true,
                critical: true,
                exhausted: false,
              },
            ],
            increases: [
              { id: "i1", scope: "cost_per_day", amount: 0.5, window: "day", createdAtMs: 1 },
            ],
          });
        },
      }),
    );
    await handle.refresh();
    expect(elements.get("agent-budget-warnings")!.children).toHaveLength(1);
    expect(elements.get("agent-budget-increases")!.children).toHaveLength(1);

    fail = true;
    handle.sessionChanged("s2");
    await flush();
    expect(elements.get("agent-budget-warnings")!.children).toHaveLength(0);
    expect(elements.get("agent-budget-increases")!.children).toHaveLength(0);
    expect(elements.get("agent-budget-paused")!.checked).toBe(false);
    expect(elements.get("agent-budget-pause")!.textContent).toBe("Pause agent");
    expect(handle.currentView()).toBeNull();
  });

  it("shows a failed status reload instead of masking it with the operation notice", async () => {
    const elements = installBudgetDom();
    let calls = 0;
    const handle = bindAgentBudgetControls(
      testDeps({
        status: async () => {
          calls += 1;
          if (calls === 2) throw new Error("Status offline.");
          return spendView();
        },
        setPaused: async (paused) => ({ paused, criticalConfirm: false }),
      }),
    );
    await handle.refresh();
    await elements.get("agent-budget-pause")!.dispatch("click");
    await flush();
    expect(elements.get("agent-budget-status")!.textContent).toBe(
      "Could not load spending status: Status offline.",
    );
  });

  it("ignores an older in-flight status load after an increase is applied", async () => {
    const elements = installBudgetDom();
    const staleLoad = deferred<AgentSpendView | null>();
    const increaseResult = deferred<AgentSpendView>();
    let statusCalls = 0;
    const handle = bindAgentBudgetControls(
      testDeps({
        status: () => {
          statusCalls += 1;
          if (statusCalls === 1) return Promise.resolve(spendView());
          return staleLoad.promise;
        },
        increase: () => increaseResult.promise,
      }),
    );
    await handle.refresh();
    handle.turnEnded();
    await flush();
    elements.get("agent-budget-scope")!.value = "requests_per_turn";
    elements.get("agent-budget-amount")!.value = "5";
    await elements.get("agent-budget-increase")!.dispatch("click");
    await flush();
    increaseResult.resolve(
      spendView({
        limits: {
          requestsPerTurn: null,
          tokensPerTurn: null,
          costPerTurn: null,
          costPerConversation: null,
          costPerDay: 5,
          costPerMonth: null,
        },
      }),
    );
    await flush();
    staleLoad.resolve(spendView());
    await flush();
    expect(handle.currentView()?.limits.costPerDay).toBe(5);
  });

  it("does not apply an in-flight increase after the active session changes", async () => {
    const elements = installBudgetDom();
    const increaseResult = deferred<AgentSpendView>();
    let active = "s1";
    const views: Record<string, AgentSpendView> = {
      s1: spendView(),
      s2: spendView({
        profileId: "p2",
        limits: {
          requestsPerTurn: null,
          tokensPerTurn: null,
          costPerTurn: null,
          costPerConversation: null,
          costPerDay: 2,
          costPerMonth: null,
        },
      }),
    };
    const handle = bindAgentBudgetControls(
      testDeps({
        activeSessionId: () => active,
        status: async (sessionId) => views[sessionId ?? ""] ?? null,
        increase: async () => increaseResult.promise,
      }),
    );
    await handle.refresh();
    elements.get("agent-budget-scope")!.value = "requests_per_turn";
    elements.get("agent-budget-amount")!.value = "5";
    await elements.get("agent-budget-increase")!.dispatch("click");
    await flush();
    active = "s2";
    handle.sessionChanged("s2");
    await flush();
    expect(handle.currentView()?.profileId).toBe("p2");

    increaseResult.resolve(
      spendView({
        limits: {
          requestsPerTurn: null,
          tokensPerTurn: null,
          costPerTurn: null,
          costPerConversation: null,
          costPerDay: 9,
          costPerMonth: null,
        },
      }),
    );
    await flush();
    expect(handle.currentView()?.profileId).toBe("p2");
    expect(handle.currentView()?.limits.costPerDay).toBe(2);
  });

  it("does not call the backend after dispose", async () => {
    installBudgetDom();
    let calls = 0;
    const handle = bindAgentBudgetControls(
      testDeps({
        status: async () => {
          calls += 1;
          return spendView();
        },
      }),
    );
    handle.dispose();
    handle.turnEnded();
    await flush();
    expect(calls).toBe(0);
  });
});
