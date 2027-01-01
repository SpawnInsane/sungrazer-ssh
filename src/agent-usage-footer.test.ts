import { afterEach, describe, expect, it, vi } from "vitest";
import indexHtml from "../index.html?raw";
import {
  AGENT_USAGE_STALE_MS,
  AGENT_USAGE_VISIBLE_KEY,
  agentUsageFooterElementIds,
  agentUsageWarning,
  agentUsageWarningKey,
  bindAgentUsageFooter,
  formatResetCountdown,
  formatUsageAge,
  formatUsageCost,
  formatUsageCount,
  formatUsageProvider,
  formatUsageSummary,
  formatUsageUsd,
  isUsageStale,
  readAgentUsageVisible,
  writeAgentUsageVisible,
  type AgentUsageFooterDeps,
} from "./agent-usage-footer";
import type { AgentUsage, AgentUsageTotals } from "./desktop";

const NOW = 1_000_000;

function totals(overrides: Partial<AgentUsageTotals> = {}): AgentUsageTotals {
  return {
    requests: 2,
    tools: 3,
    inputTokens: 100,
    outputTokens: 50,
    cachedTokens: 10,
    costUsd: 0.0123,
    estimated: true,
    ...overrides,
  };
}

function usage(overrides: Partial<AgentUsage> = {}): AgentUsage {
  return {
    profileId: "p1",
    provider: "OpenAI",
    model: "gpt-4.1",
    updatedAtMs: NOW - 20_000,
    remainingUsd: 4.2,
    limitUsd: 10,
    requestsRemaining: 18,
    requestsLimit: 20,
    tokensRemaining: 9000,
    tokensLimit: 10000,
    requestsResetMs: NOW + 90_000,
    tokensResetMs: NOW + 100_000,
    turn: totals({ requests: 1, tools: 11, inputTokens: 101, outputTokens: 51, cachedTokens: 11 }),
    conversation: totals({ requests: 2, tools: 12, inputTokens: 102, outputTokens: 52, cachedTokens: 12 }),
    session: totals({ requests: 3, tools: 13, inputTokens: 103, outputTokens: 53, cachedTokens: 13 }),
    day: totals({ requests: 4, tools: 14, inputTokens: 104, outputTokens: 54, cachedTokens: 14 }),
    month: totals({ requests: 5, tools: 15, inputTokens: 105, outputTokens: 55, cachedTokens: 15 }),
    windows: [
      { label: "Requests per minute", remainingPercent: 80, resetMs: NOW + 60_000 },
      { label: "Tokens per minute", remainingPercent: 65, resetMs: NOW + 70_000 },
    ],
    ...overrides,
  };
}

function bareUsage(overrides: Partial<AgentUsage> = {}): AgentUsage {
  return usage({
    remainingUsd: null,
    limitUsd: null,
    requestsRemaining: null,
    requestsLimit: null,
    tokensRemaining: null,
    tokensLimit: null,
    requestsResetMs: null,
    tokensResetMs: null,
    windows: [],
    ...overrides,
  });
}

describe("agent usage formatting", () => {
  it("formats reset countdowns from absolute epoch milliseconds", () => {
    expect(formatResetCountdown(null, NOW)).toBe("—");
    expect(formatResetCountdown(NOW, NOW)).toBe("resets now");
    expect(formatResetCountdown(NOW - 5_000, NOW)).toBe("resets now");
    expect(formatResetCountdown(NOW + 45_000, NOW)).toBe("resets in 45s");
    expect(formatResetCountdown(NOW + 90_000, NOW)).toBe("resets in 1m 30s");
    expect(formatResetCountdown(NOW + 3_600_000 + 5 * 60_000, NOW)).toBe("resets in 1h 5m");
    expect(formatResetCountdown(NOW + 26 * 3_600_000, NOW)).toBe("resets in 1d 2h");
  });

  it("formats update ages, stale state, counts, costs, and USD without inventing values", () => {
    expect(formatUsageAge(null, NOW)).toBe("Update time not reported");
    expect(formatUsageAge(NOW - 1_000, NOW)).toBe("just now");
    expect(formatUsageAge(NOW - 12_000, NOW)).toBe("12s ago");
    expect(formatUsageAge(NOW - 120_000, NOW)).toBe("2m ago");
    expect(isUsageStale(null, NOW)).toBe(false);
    expect(isUsageStale(NOW - AGENT_USAGE_STALE_MS, NOW)).toBe(false);
    expect(isUsageStale(NOW - AGENT_USAGE_STALE_MS - 1, NOW)).toBe(true);
    expect(formatUsageCount(null)).toBe("Not reported");
    expect(formatUsageCount(1234)).toBe("1,234");
    expect(formatUsageUsd(null)).toBe("Not reported");
    expect(formatUsageUsd(4.2)).toBe("$4.20");
    expect(formatUsageUsd(0.0012)).toBe("$0.0012");
    expect(formatUsageCost(null, true)).toBe("Not reported");
    expect(formatUsageCost(0.0123, true)).toBe("≈$0.0123 (estimated)");
    expect(formatUsageCost(0.0123, false)).toBe("$0.0123");
  });

  it("summarises provider/model plus the most specific reported limit", () => {
    expect(formatUsageSummary(null)).toBe("No active AI provider");
    expect(formatUsageSummary(usage())).toBe(
      "OpenAI · gpt-4.1 · Key limit: $4.20 of $10.00 left",
    );
    expect(formatUsageSummary(usage({ limitUsd: null }))).toBe(
      "OpenAI · gpt-4.1 · Key limit: $4.20 left",
    );
    expect(
      formatUsageSummary(
        bareUsage({ requestsRemaining: 7, requestsLimit: 10 }),
      ),
    ).toBe("OpenAI · gpt-4.1 · Requests rate: 7 of 10 left");
    expect(
      formatUsageSummary(
        bareUsage({ tokensRemaining: 500 }),
      ),
    ).toBe("OpenAI · gpt-4.1 · Tokens rate: 500 left");
    expect(
      formatUsageSummary(
        bareUsage({
          windows: [
            { label: "Tokens per minute", remainingPercent: 66, resetMs: null },
            { label: "Requests per minute", remainingPercent: 22, resetMs: null },
          ],
        }),
      ),
    ).toBe("OpenAI · gpt-4.1 · Lowest subscription window: 22% (Requests per minute)");
    expect(formatUsageSummary(bareUsage())).toBe(
      "OpenAI · gpt-4.1 · No provider limits reported",
    );
    expect(formatUsageSummary(bareUsage(), NOW)).toBe(
      "OpenAI · gpt-4.1 · No provider limits reported",
    );
    expect(
      formatUsageSummary(usage({ updatedAtMs: NOW - AGENT_USAGE_STALE_MS - 1000 }), NOW),
    ).toBe("OpenAI · gpt-4.1 · Key limit: $4.20 of $10.00 left · stale");
  });
});

describe("agent usage warnings", () => {
  it("returns no warning when nothing is reported, never inventing balances", () => {
    expect(agentUsageWarning(null)).toBeNull();
    expect(agentUsageWarning(bareUsage())).toBeNull();
    expect(
      agentUsageWarning(usage({ remainingUsd: 4.2, limitUsd: null, requestsRemaining: 18, requestsLimit: null, tokensRemaining: 9, tokensLimit: null, windows: [] })),
    ).toBeNull();
  });

  it("classifies 50, 25, 10, 5, and 0 percent remaining thresholds", () => {
    const percent = (value: number) =>
      agentUsageWarning(
        bareUsage({
          remainingUsd: value,
          limitUsd: 100,
        }),
      );
    expect(percent(60)).toBeNull();
    expect(percent(50)).toMatchObject({
      source: "key",
      label: "Key limit",
      threshold: 50,
      severity: "notice",
      assertive: false,
    });
    expect(percent(25)).toMatchObject({ threshold: 25, severity: "caution" });
    expect(percent(10)).toMatchObject({ threshold: 10, severity: "warning" });
    expect(percent(5.5)).toMatchObject({ threshold: 10, severity: "warning" });
    expect(percent(5)).toMatchObject({ threshold: 5, severity: "critical", assertive: true });
    expect(percent(0)).toMatchObject({ threshold: 0, severity: "exhausted", assertive: true });
    expect(agentUsageWarning(bareUsage({ requestsRemaining: 0, requestsLimit: 10 }))).toMatchObject({
      source: "quota",
      label: "Requests rate",
      remainingPercent: 0,
      threshold: 0,
      message: "Requests rate exhausted (0% remaining).",
    });
  });

  it("picks the lowest reported limit across key, request/token rates, and subscription windows", () => {
    const warning = agentUsageWarning(
      usage({
        remainingUsd: 80,
        limitUsd: 100,
        requestsRemaining: 30,
        requestsLimit: 100,
        tokensRemaining: 5,
        tokensLimit: 100,
        windows: [{ label: "Requests per minute", remainingPercent: 15, resetMs: null }],
      }),
    );
    expect(warning).toMatchObject({
      source: "quota",
      label: "Tokens rate",
      remainingPercent: 5,
      threshold: 5,
      severity: "critical",
      message: "Tokens rate critically low: 5% remaining.",
    });
    const rate = agentUsageWarning(
      usage({
        remainingUsd: 90,
        limitUsd: 100,
        requestsRemaining: 90,
        requestsLimit: 100,
        tokensRemaining: 90,
        tokensLimit: 100,
        windows: [{ label: "Requests per hour", remainingPercent: 24, resetMs: null }],
      }),
    );
    expect(rate).toMatchObject({
      source: "rate",
      label: "Requests per hour",
      threshold: 25,
      severity: "caution",
      message: "Requests per hour warning: 24% remaining.",
    });
    expect(agentUsageWarningKey(warning)).toBe("quota|Tokens rate|5");
    expect(agentUsageWarningKey(null)).toBe("");
  });
});

class FakeElement {
  hidden = false;
  disabled = false;
  checked = false;
  type = "";
  textContent = "";
  innerHTML = "";
  value = "";
  className = "";
  title = "";
  parent: FakeElement | null = null;
  readonly style: Record<string, string> = {};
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
    add: (...names: string[]): void => {
      for (const name of names) this.classes.add(name);
    },
    remove: (...names: string[]): void => {
      for (const name of names) this.classes.delete(name);
    },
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

  remove(): void {
    const parent = this.parent;
    if (!parent) return;
    const index = parent.children.indexOf(this);
    if (index >= 0) parent.children.splice(index, 1);
    this.parent = null;
  }

  setAttribute(name: string, value: string): void {
    this.attributes.set(name, value);
  }

  getAttribute(name: string): string | null {
    return this.attributes.get(name) ?? null;
  }

  focus(): void {}
}

function textOf(element: FakeElement): string {
  return [element.textContent, ...element.children.map((child) => textOf(child))].join(" ");
}

function installUsageDom(omitId?: string): Map<string, FakeElement> {
  const elements = new Map<string, FakeElement>();
  for (const id of agentUsageFooterElementIds) {
    if (id === omitId) continue;
    const element = new FakeElement(id);
    if (id === "agent-usage-footer" || id === "agent-usage-warning") {
      element.hidden = false;
    } else {
      element.hidden = true;
    }
    elements.set(id, element);
  }
  const documentLike = {
    getElementById: (id: string) => elements.get(id) ?? null,
    createElement: (tag: string) => new FakeElement(tag),
  };
  (globalThis as unknown as { document: unknown }).document = documentLike;
  return elements;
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

function flush(): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, 0));
}

function isHidden(element: FakeElement | undefined): boolean {
  let current: FakeElement | null = element ?? null;
  while (current) {
    if (current.hidden) return true;
    current = current.parent;
  }
  return false;
}

afterEach(() => {
  vi.useRealTimers();
  try {
    localStorage.clear();
  } catch {
    // localStorage is optional in the test environment.
  }
});

describe("agent usage footer persistence", () => {
  it("defaults to visible and stores the Settings hide toggle", () => {
    const storage = new Map<string, string>();
    const localStorageLike = {
      getItem: (key: string) => storage.get(key) ?? null,
      setItem: (key: string, value: string) => void storage.set(key, value),
    };
    (globalThis as unknown as { localStorage: unknown }).localStorage = localStorageLike;
    expect(readAgentUsageVisible()).toBe(true);
    writeAgentUsageVisible(false);
    expect(storage.get(AGENT_USAGE_VISIBLE_KEY)).toBe("false");
    expect(readAgentUsageVisible()).toBe(false);
    writeAgentUsageVisible(true);
    expect(readAgentUsageVisible()).toBe(true);
  });
});

describe("agent usage footer markup contract", () => {
  it("keeps every usage footer and Settings id present and unique in index.html", () => {
    const ids = [...indexHtml.matchAll(/\bid=["']([^"']+)["']/g)].map((match) => match[1]);
    for (const id of [...agentUsageFooterElementIds, "agent-usage-visible"]) {
      expect(ids.filter((candidate) => candidate === id)).toHaveLength(1);
    }
  });
});

describe("agent usage footer binding", () => {
  it("names a missing element instead of attaching listeners to null", () => {
    installUsageDom("agent-usage-refresh");
    expect(() =>
      bindAgentUsageFooter({
        usage: async () => null,
        visible: () => true,
      }),
    ).toThrow(/#agent-usage-refresh/);
  });

  it("shows the compact bar above the composer by default and hides it from Settings", async () => {
    const elements = installUsageDom();
    let visible = true;
    let calls = 0;
    const handle = bindAgentUsageFooter({
      usage: async () => {
        calls += 1;
        return usage();
      },
      visible: () => visible,
      activeSessionId: () => "s1",
      now: () => NOW,
    });
    const footer = elements.get("agent-usage-footer")!;
    expect(footer.hidden).toBe(false);
    expect(calls).toBe(0);

    handle.dockOpened();
    await flush();
    expect(calls).toBe(1);
    expect(elements.get("agent-usage-summary")!.textContent).toContain("OpenAI · gpt-4.1");
    expect(elements.get("agent-usage-summary")!.textContent).toContain("Key limit: $4.20 of $10.00 left");

    visible = false;
    handle.setVisible(false);
    expect(footer.hidden).toBe(true);
    visible = true;
    handle.setVisible(true);
    await flush();
    expect(footer.hidden).toBe(false);
    expect(calls).toBe(2);
  });

  it("starts hidden without requesting usage when the bar is disabled", async () => {
    const elements = installUsageDom();
    let visible = false;
    let calls = 0;
    const handle = bindAgentUsageFooter({
      usage: async () => {
        calls += 1;
        return usage();
      },
      visible: () => visible,
      activeSessionId: () => "s1",
      now: () => NOW,
    });
    const footer = elements.get("agent-usage-footer")!;
    expect(footer.hidden).toBe(true);
    handle.dockOpened();
    await flush();
    expect(calls).toBe(0);
    expect(footer.hidden).toBe(true);
    visible = true;
    handle.setVisible(true);
    await flush();
    expect(calls).toBe(1);
    expect(footer.hidden).toBe(false);
  });

  it("expands all periods with tool counts, quota, rate windows, and estimate labels", async () => {
    const elements = installUsageDom();
    const handle = bindAgentUsageFooter({
      usage: async () => usage(),
      visible: () => true,
      activeSessionId: () => "s1",
      now: () => NOW,
    });
    handle.dockOpened();
    await flush();

    const details = elements.get("agent-usage-details")!;
    const detailsToggle = elements.get("agent-usage-details-toggle")!;
    expect(details.hidden).toBe(true);
    expect(detailsToggle.getAttribute("aria-expanded")).toBe("false");

    await detailsToggle.dispatch("click");
    expect(details.hidden).toBe(false);
    expect(detailsToggle.getAttribute("aria-expanded")).toBe("true");
    const text = textOf(details);
    for (const fragment of [
      "Key limit (provider-reported)",
      "$4.20",
      "$10.00",
      "Request and token rates (provider-reported)",
      "18 of 20",
      "9,000 of 10,000",
      "resets in 1m 30s",
      "Subscription windows (provider-reported)",
      "Requests per minute",
      "80%",
      "resets in 1m",
      "Local usage totals (estimated costs marked)",
      "Turn",
      "Conversation",
      "Session",
      "Day (UTC)",
      "Month (UTC)",
      "11",
      "12",
      "13",
      "14",
      "15",
      "101",
      "105",
      "≈$0.0123 (estimated)",
    ]) {
      expect(text).toContain(fragment);
    }
  });

  it("collapses to a compact summary and restores controls", async () => {
    const elements = installUsageDom();
    const handle = bindAgentUsageFooter({
      usage: async () => usage(),
      visible: () => true,
      activeSessionId: () => "s1",
      now: () => NOW,
    });
    handle.dockOpened();
    await flush();
    const footer = elements.get("agent-usage-footer")!;
    const detailsToggle = elements.get("agent-usage-details-toggle")!;
    const collapse = elements.get("agent-usage-collapse")!;
    const refresh = elements.get("agent-usage-refresh")!;
    await detailsToggle.dispatch("click");
    expect(elements.get("agent-usage-details")!.hidden).toBe(false);

    await collapse.dispatch("click");
    expect(footer.classList.contains("collapsed")).toBe(true);
    expect(elements.get("agent-usage-details")!.hidden).toBe(true);
    expect(detailsToggle.hidden).toBe(true);
    expect(refresh.hidden).toBe(true);
    expect(collapse.getAttribute("aria-expanded")).toBe("false");

    await collapse.dispatch("click");
    expect(footer.classList.contains("collapsed")).toBe(false);
    expect(detailsToggle.hidden).toBe(false);
    expect(refresh.hidden).toBe(false);
    expect(collapse.getAttribute("aria-expanded")).toBe("true");
  });

  it("refreshes manually with the refresh flag and ignores stale replies", async () => {
    const elements = installUsageDom();
    const first = deferred<AgentUsage | null>();
    const second = deferred<AgentUsage | null>();
    const calls: Array<[string | null, boolean]> = [];
    const pending = [first, second];
    const handle = bindAgentUsageFooter({
      usage: (sessionId, refresh) => {
        calls.push([sessionId, refresh]);
        return pending.shift()!.promise;
      },
      visible: () => true,
      activeSessionId: () => "s1",
      now: () => NOW,
    });
    handle.dockOpened();
    await flush();
    expect(calls).toEqual([["s1", false]]);
    expect(elements.get("agent-usage-refresh")!.disabled).toBe(true);

    const manual = elements.get("agent-usage-refresh")!.dispatch("click");
    await flush();
    expect(calls).toEqual([
      ["s1", false],
      ["s1", true],
    ]);

    second.resolve(usage({ provider: "Fresh", model: "fresh-model", profileId: "p1" }));
    await flush();
    expect(elements.get("agent-usage-summary")!.textContent).toContain("Fresh · fresh-model");

    first.resolve(usage({ provider: "Stale", model: "stale-model" }));
    await flush();
    expect(elements.get("agent-usage-summary")!.textContent).toContain("Fresh · fresh-model");
    expect(elements.get("agent-usage-summary")!.textContent).not.toContain("Stale");
    await manual;
  });

  it("discards responses after provider, session, and turn changes", async () => {
    const elements = installUsageDom();
    const requests: Array<{ sessionId: string | null; result: ReturnType<typeof deferred<AgentUsage | null>> }> = [];
    const handle = bindAgentUsageFooter({
      usage: (sessionId) => {
        const result = deferred<AgentUsage | null>();
        requests.push({ sessionId, result });
        return result.promise;
      },
      visible: () => true,
      activeSessionId: () => "s1",
      now: () => NOW,
    });
    handle.dockOpened();
    await flush();
    expect(requests).toHaveLength(1);

    handle.providerChanged("p2");
    await flush();
    expect(requests).toHaveLength(2);
    requests[1].result.resolve(usage({ provider: "Provider B", model: "b-model", profileId: "p2" }));
    await flush();
    expect(elements.get("agent-usage-summary")!.textContent).toContain("Provider B");
    requests[0].result.resolve(usage({ provider: "Provider A", model: "a-model", profileId: "p1" }));
    await flush();
    expect(elements.get("agent-usage-summary")!.textContent).toContain("Provider B");
    expect(elements.get("agent-usage-summary")!.textContent).not.toContain("Provider A");

    handle.sessionChanged("s2");
    await flush();
    expect(requests).toHaveLength(3);
    expect(requests[2].sessionId).toBe("s2");
    const detailsToggle = elements.get("agent-usage-details-toggle")!;
    await detailsToggle.dispatch("click");
    handle.refresh();
    await flush();
    expect(requests).toHaveLength(4);
    handle.turnStarted();
    requests[3].result.resolve(usage({ provider: "Mid-turn", model: "m" }));
    await flush();
    expect(elements.get("agent-usage-summary")!.textContent).not.toContain("Mid-turn");

    handle.turnEnded();
    await flush();
    expect(requests).toHaveLength(5);
    requests[4].result.resolve(usage({ provider: "After turn", model: "m2", profileId: "p2" }));
    await flush();
    expect(elements.get("agent-usage-summary")!.textContent).toContain("After turn");
  });

  it("discards a reply for a provider that is no longer selected", async () => {
    const elements = installUsageDom();
    const pending: Array<ReturnType<typeof deferred<AgentUsage | null>>> = [];
    let selected: string | null = "p2";
    const handle = bindAgentUsageFooter({
      usage: () => {
        const result = deferred<AgentUsage | null>();
        pending.push(result);
        return result.promise;
      },
      visible: () => true,
      activeProviderId: () => selected,
      activeSessionId: () => "s1",
      now: () => NOW,
    });
    handle.dockOpened();
    await flush();
    pending[0].resolve(usage({ profileId: "p1", provider: "Old provider", model: "old" }));
    await flush();
    expect(elements.get("agent-usage-summary")!.textContent).not.toContain("Old provider");
    expect(handle.currentUsage()).toBeNull();

    const refreshed = handle.refresh();
    await flush();
    expect(pending).toHaveLength(2);
    pending[1].resolve(usage({ profileId: "p2", provider: "Selected provider", model: "new" }));
    await refreshed;
    expect(elements.get("agent-usage-summary")!.textContent).toContain("Selected provider");
    expect(handle.currentUsage()?.profileId).toBe("p2");
  });

  it("does not poll while the dock is closed and stops the countdown timer", async () => {
    vi.useFakeTimers();
    const elements = installUsageDom();
    let clock = NOW;
    let calls = 0;
    const handle = bindAgentUsageFooter({
      usage: async () => {
        calls += 1;
        return usage();
      },
      visible: () => true,
      activeSessionId: () => "s1",
      now: () => clock,
    });
    handle.dockOpened();
    await vi.advanceTimersByTimeAsync(0);
    expect(calls).toBe(1);
    await elements.get("agent-usage-details-toggle")!.dispatch("click");
    const details = elements.get("agent-usage-details")!;
    expect(textOf(details)).toContain("resets in 1m 30s");

    clock += 1_000;
    await vi.advanceTimersByTimeAsync(1_000);
    expect(textOf(details)).toContain("resets in 1m 29s");
    expect(calls).toBe(1);

    handle.dockClosed();
    const frozen = textOf(details);
    clock += 10_000;
    await vi.advanceTimersByTimeAsync(120_000);
    expect(calls).toBe(1);
    expect(textOf(details)).toBe(frozen);

    handle.dockOpened();
    await vi.advanceTimersByTimeAsync(0);
    expect(calls).toBe(2);
  });

  it("announces accessible warnings only when the threshold changes", async () => {
    const elements = installUsageDom();
    let current = usage({
      remainingUsd: 25,
      limitUsd: 100,
      requestsRemaining: 90,
      requestsLimit: 100,
      tokensRemaining: 90,
      tokensLimit: 100,
      windows: [{ label: "Requests per minute", remainingPercent: 90, resetMs: NOW + 60_000 }],
    });
    const handle = bindAgentUsageFooter({
      usage: async () => current,
      visible: () => true,
      activeSessionId: () => "s1",
      now: () => NOW,
    });
    const live = elements.get("agent-usage-warning")!;
    const badge = elements.get("agent-usage-warning-badge")!;
    handle.dockOpened();
    await flush();
    expect(live.getAttribute("role")).toBe("status");
    expect(live.getAttribute("aria-live")).toBe("polite");
    expect(live.textContent).toBe("Key limit warning: 25% remaining.");
    expect(badge.hidden).toBe(false);
    expect(badge.textContent).toBe("25% left");

    current = usage({
      remainingUsd: 0,
      limitUsd: 100,
      requestsRemaining: 90,
      requestsLimit: 100,
      tokensRemaining: 90,
      tokensLimit: 100,
      windows: [],
    });
    await handle.refresh();
    expect(live.getAttribute("role")).toBe("alert");
    expect(live.getAttribute("aria-live")).toBe("assertive");
    expect(live.textContent).toBe("Key limit exhausted (0% remaining).");
    expect(badge.textContent).toBe("0% left");
  });

  it("renders no-provider and error states without fabricating balances", async () => {
    const elements = installUsageDom();
    let outcome: Promise<AgentUsage | null> = Promise.resolve(null);
    const handle = bindAgentUsageFooter({
      usage: () => outcome,
      visible: () => true,
      activeSessionId: () => "s1",
      now: () => NOW,
    });
    handle.dockOpened();
    await flush();
    expect(elements.get("agent-usage-summary")!.textContent).toBe("No active AI provider");
    expect(elements.get("agent-usage-warning-badge")!.hidden).toBe(true);
    await elements.get("agent-usage-details-toggle")!.dispatch("click");
    const details = textOf(elements.get("agent-usage-details")!);
    expect(details).toContain("No active AI provider");
    expect(details).not.toContain("$");

    outcome = Promise.reject(new Error("usage endpoint offline"));
    await handle.refresh();
    expect(elements.get("agent-usage-summary")!.textContent).toBe("Usage unavailable");
    expect(textOf(elements.get("agent-usage-details")!)).toContain("Could not load usage: usage endpoint offline");
  });

  it("marks cached usage when a refresh fails and clears the mark on success", async () => {
    const elements = installUsageDom();
    let outcome: Promise<AgentUsage | null> = Promise.resolve(usage());
    const handle = bindAgentUsageFooter({
      usage: () => outcome,
      visible: () => true,
      activeSessionId: () => "s1",
      now: () => NOW,
    });
    handle.dockOpened();
    await flush();
    const summary = elements.get("agent-usage-summary")!;
    expect(summary.textContent).toContain("Key limit: $4.20 of $10.00 left");
    expect(summary.textContent).not.toContain("refresh failed");
    expect(summary.title).toBe("");

    outcome = Promise.reject(new Error("usage endpoint offline"));
    await handle.refresh();
    expect(summary.textContent).toContain("Key limit: $4.20 of $10.00 left");
    expect(summary.textContent).toContain("refresh failed");
    expect(summary.title).toContain("usage endpoint offline");

    outcome = Promise.resolve(usage({ model: "gpt-4.2" }));
    await handle.refresh();
    expect(summary.textContent).toContain("gpt-4.2");
    expect(summary.textContent).not.toContain("refresh failed");
    expect(summary.title).toBe("");
  });
});


describe("built-in provider usage shapes", () => {
  const baseTotals = totals();

  function providerUsage(overrides: Partial<AgentUsage>): AgentUsage {
    return {
      profileId: "profile-1",
      provider: "openai",
      model: "model-1",
      updatedAtMs: NOW - 5_000,
      remainingUsd: null,
      limitUsd: null,
      requestsRemaining: null,
      requestsLimit: null,
      tokensRemaining: null,
      tokensLimit: null,
      requestsResetMs: null,
      tokensResetMs: null,
      turn: baseTotals,
      conversation: baseTotals,
      session: baseTotals,
      day: baseTotals,
      month: baseTotals,
      windows: [],
      ...overrides,
    };
  }

  it("maps canonical built-in provider slugs to display labels without rewriting custom names", () => {
    expect(formatUsageProvider("openai")).toBe("OpenAI");
    expect(formatUsageProvider("OPENAI")).toBe("OpenAI");
    expect(formatUsageProvider("anthropic")).toBe("Anthropic");
    expect(formatUsageProvider("openrouter")).toBe("OpenRouter");
    expect(formatUsageProvider("opencode-go")).toBe("OpenCode Go");
    expect(formatUsageProvider("custom")).toBe("Custom provider");
    expect(formatUsageProvider("Lab gateway")).toBe("Lab gateway");
    expect(formatUsageProvider("  ")).toBe("");
  });

  it("summarises OpenAI request and token rate headers and resets", () => {
    const openai = providerUsage({
      provider: "openai",
      model: "gpt-4.1",
      requestsRemaining: 49,
      requestsLimit: 60,
      requestsResetMs: NOW + 1_000,
      tokensRemaining: 149_984,
      tokensLimit: 150_000,
      tokensResetMs: NOW + 360_000,
    });
    expect(formatUsageSummary(openai, NOW)).toBe(
      "OpenAI · gpt-4.1 · Requests rate: 49 of 60 left",
    );
    expect(agentUsageWarning(openai)).toBeNull();
  });

  it("summarises Anthropic rate headers with the lowest remaining rate and timestamp resets", () => {
    const anthropic = providerUsage({
      provider: "anthropic",
      model: "claude-sonnet-4-5",
      requestsRemaining: 92,
      requestsLimit: 100,
      requestsResetMs: NOW + 60_000,
      tokensRemaining: 5_000,
      tokensLimit: 10_000,
      tokensResetMs: NOW + 3_600_000,
    });
    expect(formatUsageSummary(anthropic, NOW)).toBe(
      "Anthropic · claude-sonnet-4-5 · Tokens rate: 5,000 of 10,000 left",
    );
    expect(agentUsageWarning(anthropic)).toMatchObject({
      source: "quota",
      label: "Tokens rate",
      remainingPercent: 50,
      threshold: 50,
      severity: "notice",
    });
  });

  it("summarises OpenRouter key limits even when rate headers are also present", () => {
    const openrouter = providerUsage({
      provider: "openrouter",
      model: "openrouter/auto",
      remainingUsd: 2,
      limitUsd: 5,
      requestsRemaining: 19,
      requestsLimit: 20,
      requestsResetMs: NOW + 60_000,
      tokensRemaining: 19,
      tokensLimit: 20,
      tokensResetMs: NOW + 60_000,
    });
    expect(formatUsageSummary(openrouter, NOW)).toBe(
      "OpenRouter · openrouter/auto · Key limit: $2.00 of $5.00 left",
    );
    expect(agentUsageWarning(openrouter)).toMatchObject({
      source: "key",
      label: "Key limit",
      remainingPercent: 40,
      threshold: 50,
      severity: "notice",
    });
  });

  it("summarises OpenCode Go subscription windows instead of a leftover request header", () => {
    const opencode = providerUsage({
      provider: "opencode-go",
      model: "kimi-k2",
      requestsRemaining: 91,
      requestsLimit: 100,
      requestsResetMs: NOW + 1_000,
      tokensRemaining: 82_000,
      tokensLimit: 100_000,
      tokensResetMs: NOW + 2_000,
      windows: [
        { label: "5-hour", remainingPercent: 70, resetMs: NOW + 3_600_000 },
        { label: "Weekly", remainingPercent: 40, resetMs: NOW + 7 * 86_400_000 },
        { label: "Monthly", remainingPercent: 60, resetMs: NOW + 30 * 86_400_000 },
      ],
    });
    expect(formatUsageSummary(opencode, NOW)).toBe(
      "OpenCode Go · kimi-k2 · Lowest subscription window: 40% (Weekly)",
    );
    expect(agentUsageWarning(opencode)).toMatchObject({
      source: "rate",
      label: "Weekly",
      remainingPercent: 40,
      threshold: 50,
      severity: "notice",
    });
  });

  it("does not invent limits for unsupported provider usage", () => {
    const openrouterUnlimited = providerUsage({
      provider: "openrouter",
      model: "openrouter/auto",
    });
    expect(formatUsageSummary(openrouterUnlimited, NOW)).toBe(
      "OpenRouter · openrouter/auto · No provider limits reported",
    );
    expect(agentUsageWarning(openrouterUnlimited)).toBeNull();
  });

  it("renders every built-in provider's supported limits and resets in the details view", async () => {
    vi.useFakeTimers();
    const elements = installUsageDom();
    const shapes: AgentUsage[] = [
      providerUsage({
        provider: "openai",
        model: "gpt-4.1",
        profileId: "p-openai",
        requestsRemaining: 49,
        requestsLimit: 60,
        requestsResetMs: NOW + 1_000,
        tokensRemaining: 149_984,
        tokensLimit: 150_000,
        tokensResetMs: NOW + 360_000,
      }),
      providerUsage({
        provider: "anthropic",
        model: "claude-sonnet-4-5",
        profileId: "p-anthropic",
        requestsRemaining: 92,
        requestsLimit: 100,
        requestsResetMs: NOW + 60_000,
        tokensRemaining: 5_000,
        tokensLimit: 10_000,
        tokensResetMs: NOW + 3_600_000,
      }),
      providerUsage({
        provider: "openrouter",
        model: "openrouter/auto",
        profileId: "p-openrouter",
        remainingUsd: 4.62,
        limitUsd: 5,
      }),
      providerUsage({
        provider: "opencode-go",
        model: "kimi-k2",
        profileId: "p-opencode-go",
        requestsRemaining: 91,
        requestsLimit: 100,
        requestsResetMs: NOW + 1_000,
        tokensRemaining: 82_000,
        tokensLimit: 100_000,
        tokensResetMs: NOW + 2_000,
        windows: [
          { label: "5-hour", remainingPercent: 70, resetMs: NOW + 3_600_000 },
          { label: "Weekly", remainingPercent: 40, resetMs: NOW + 7 * 86_400_000 },
          { label: "Monthly", remainingPercent: 60, resetMs: NOW + 30 * 86_400_000 },
        ],
      }),
    ];
    const expectations: Array<{ summary: string; details: string[] }> = [
      {
        summary: "OpenAI · gpt-4.1 · Requests rate: 49 of 60 left",
        details: [
          "OpenAI · gpt-4.1",
          "Request and token rates (provider-reported)",
          "49 of 60 remaining",
          "resets in 1s",
          "149,984 of 150,000 remaining",
          "resets in 6m",
          "Subscription windows (provider-reported)",
          "No subscription windows reported.",
        ],
      },
      {
        summary: "Anthropic · claude-sonnet-4-5 · Tokens rate: 5,000 of 10,000 left",
        details: [
          "Anthropic · claude-sonnet-4-5",
          "92 of 100 remaining",
          "resets in 1m",
          "5,000 of 10,000 remaining",
          "resets in 1h 0m",
        ],
      },
      {
        summary: "OpenRouter · openrouter/auto · Key limit: $4.62 of $5.00 left",
        details: [
          "OpenRouter · openrouter/auto",
          "Key limit (provider-reported)",
          "$4.62",
          "$5.00",
        ],
      },
      {
        summary: "OpenCode Go · kimi-k2 · Lowest subscription window: 40% (Weekly)",
        details: [
          "OpenCode Go · kimi-k2",
          "Subscription windows (provider-reported)",
          "5-hour",
          "70% remaining · resets in 1h 0m",
          "Weekly",
          "40% remaining · resets in 7d 0h",
          "Monthly",
          "60% remaining · resets in 30d 0h",
        ],
      },
    ];

    for (const [index, shape] of shapes.entries()) {
      const handle = bindAgentUsageFooter({
        usage: async () => shape,
        visible: () => true,
        activeSessionId: () => "s1",
        now: () => NOW,
      });
      handle.dockOpened();
      await vi.advanceTimersByTimeAsync(0);
      expect(elements.get("agent-usage-summary")!.textContent).toBe(expectations[index].summary);
      const toggle = elements.get("agent-usage-details-toggle")!;
      if (toggle.getAttribute("aria-expanded") !== "true") {
        await toggle.dispatch("click");
      }
      const text = textOf(elements.get("agent-usage-details")!);
      for (const fragment of expectations[index].details) {
        expect(text).toContain(fragment);
      }
      handle.dispose();
    }
  });

  it("ticks OpenAI token reset and OpenCode Go subscription reset countdowns", async () => {
    vi.useFakeTimers();
    const elements = installUsageDom();
    let clock = NOW;
    const openai = providerUsage({
      provider: "openai",
      model: "gpt-4.1",
      tokensRemaining: 1_000,
      tokensLimit: 10_000,
      tokensResetMs: NOW + 2_000,
    });
    const handle = bindAgentUsageFooter({
      usage: async () => openai,
      visible: () => true,
      activeSessionId: () => "s1",
      now: () => clock,
    });
    handle.dockOpened();
    await vi.advanceTimersByTimeAsync(0);
    await elements.get("agent-usage-details-toggle")!.dispatch("click");
    const details = elements.get("agent-usage-details")!;
    expect(textOf(details)).toContain("resets in 2s");
    clock += 1_000;
    await vi.advanceTimersByTimeAsync(1_000);
    expect(textOf(details)).toContain("resets in 1s");
    clock += 1_000;
    await vi.advanceTimersByTimeAsync(1_000);
    expect(textOf(details)).toContain("resets now");
    handle.dispose();

    const opencode = providerUsage({
      provider: "opencode-go",
      model: "kimi-k2",
      windows: [{ label: "5-hour", remainingPercent: 70, resetMs: clock + 3_600_000 }],
    });
    const second = bindAgentUsageFooter({
      usage: async () => opencode,
      visible: () => true,
      activeSessionId: () => "s1",
      now: () => clock,
    });
    second.dockOpened();
    await vi.advanceTimersByTimeAsync(0);
    await elements.get("agent-usage-details-toggle")!.dispatch("click");
    const opencodeDetails = textOf(elements.get("agent-usage-details")!);
    expect(opencodeDetails).toContain("70% remaining · resets in 1h 0m");
    clock += 60_000;
    await vi.advanceTimersByTimeAsync(60_000);
    expect(textOf(elements.get("agent-usage-details")!)).toContain("70% remaining · resets in 59m 0s");
    second.dispose();
  });
});
