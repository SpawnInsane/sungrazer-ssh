import { describe, expect, it } from "vitest";
import {
  AGENT_SPEND_SCOPES,
  formatSpendLimit,
  spendStatusSummary,
  spendWarningCount,
  validateSpendIncrease,
  type AgentSpendView,
} from "./agent-budget";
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

function view(overrides: Partial<AgentSpendView> = {}): AgentSpendView {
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

describe("agent budget increase validation", () => {
  it("accepts dollar amounts for cost scopes with an optional symbol or commas", () => {
    expect(validateSpendIncrease("cost_per_day", "0.50")).toEqual({ ok: true, amount: 0.5 });
    expect(validateSpendIncrease("cost_per_turn", "$1,250.75")).toEqual({ ok: true, amount: 1250.75 });
    expect(validateSpendIncrease("cost_per_month", ".5")).toEqual({ ok: true, amount: 0.5 });
  });

  it("accepts only whole positive numbers for request and token scopes", () => {
    expect(validateSpendIncrease("requests_per_turn", "5")).toEqual({ ok: true, amount: 5 });
    expect(validateSpendIncrease("tokens_per_turn", "20000")).toEqual({ ok: true, amount: 20000 });
    expect(validateSpendIncrease("tokens_per_turn", "1.5")).toMatchObject({ ok: false });
    expect(validateSpendIncrease("requests_per_turn", "$5")).toMatchObject({ ok: false });
  });

  it("rejects empty, zero, negative, malformed and oversized increases", () => {
    expect(validateSpendIncrease("cost_per_day", "")).toMatchObject({ ok: false });
    expect(validateSpendIncrease("cost_per_day", "0")).toMatchObject({ ok: false });
    expect(validateSpendIncrease("cost_per_day", "-1")).toMatchObject({ ok: false });
    expect(validateSpendIncrease("cost_per_day", "abc")).toMatchObject({ ok: false });
    expect(validateSpendIncrease("cost_per_day", "1e12")).toMatchObject({ ok: false });
    expect(validateSpendIncrease("cost_per_day", "1000001")).toMatchObject({ ok: false });
    expect(validateSpendIncrease("tokens_per_turn", "4294967296")).toMatchObject({ ok: false });
    expect(validateSpendIncrease("unknown" as never, "1")).toMatchObject({ ok: false });
  });

  it("covers every scope offered by the settings picker", () => {
    expect(AGENT_SPEND_SCOPES.map((entry) => entry.value)).toEqual([
      "requests_per_turn",
      "tokens_per_turn",
      "cost_per_turn",
      "cost_per_conversation",
      "cost_per_day",
      "cost_per_month",
    ]);
  });
});

describe("agent budget status text", () => {
  it("formats limits without inventing values that are not configured", () => {
    expect(formatSpendLimit("cost_per_day", null)).toBe("Not set");
    expect(formatSpendLimit("cost_per_day", 1.5)).toBe("$1.50");
    expect(formatSpendLimit("cost_per_turn", 0.0125)).toBe("$0.0125");
    expect(formatSpendLimit("requests_per_turn", 20)).toBe("20");
    expect(formatSpendLimit("tokens_per_turn", 20000)).toBe("20,000");
  });

  it("reports pause, blocks, confirmations, in-flight reservations and warnings", () => {
    expect(spendStatusSummary(null)).toBe("No active provider profile.");
    expect(spendStatusSummary(view({ paused: true }))).toContain("Paused");
    expect(
      spendStatusSummary(
        view({ blocked: true, blockCode: "budget_exceeded", blockMessage: "AI agent paused: cost per day limit" }),
      ),
    ).toBe("AI agent paused: cost per day limit");
    expect(spendStatusSummary(view({ needsConfirmation: true }))).toContain("confirmation");
    expect(spendStatusSummary(view({ pendingRequests: 1 }))).toContain("1 provider request is in flight");
    expect(spendStatusSummary(view({ pendingRequests: 2 }))).toContain("2 provider requests are in flight");
    const warning = {
      code: "remaining_percent",
      scope: "day",
      message: "AI agent day budget: 20.0% remaining.",
      remainingPercent: 20,
      remainingUsd: 0.2,
      thresholdPercent: 20,
      thresholdUsd: null,
      estimated: true,
      critical: true,
      exhausted: false,
    };
    expect(spendStatusSummary(view({ warnings: [warning] }))).toBe(warning.message);
    expect(spendWarningCount(view({ warnings: [warning] }))).toBe(1);
    expect(spendWarningCount(view())).toBe(0);
  });

  it("keeps estimated costs distinct in limits and warnings", () => {
    const current = view({
      day: totals({ requests: 1, costUsd: 0.8, estimated: true }),
      limits: {
        requestsPerTurn: null,
        tokensPerTurn: null,
        costPerTurn: null,
        costPerConversation: null,
        costPerDay: 1,
        costPerMonth: null,
      },
      warnings: [
        {
          code: "remaining_percent",
          scope: "day",
          message: "AI agent day budget: 20.0% remaining ($0.2000 estimated of $1.0000).",
          remainingPercent: 20,
          remainingUsd: 0.2,
          thresholdPercent: 20,
          thresholdUsd: null,
          estimated: true,
          critical: true,
          exhausted: false,
        },
      ],
    });
    expect(current.day.estimated).toBe(true);
    expect(current.warnings[0].estimated).toBe(true);
    expect(spendStatusSummary(current)).toContain("estimated");
  });
});
