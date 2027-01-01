import { invoke, isTauri } from "@tauri-apps/api/core";
import type { AgentUsageTotals } from "./desktop";

/** Spending counters that an explicit settings increase can extend. */
export type AgentSpendScope =
  | "requests_per_turn"
  | "tokens_per_turn"
  | "cost_per_turn"
  | "cost_per_conversation"
  | "cost_per_day"
  | "cost_per_month";

export interface AgentSpendWarning {
  code: string;
  scope: string;
  message: string;
  remainingPercent: number | null;
  remainingUsd: number | null;
  thresholdPercent: number | null;
  thresholdUsd: number | null;
  estimated: boolean;
  critical: boolean;
  exhausted: boolean;
}

export interface AgentSpendLimits {
  requestsPerTurn: number | null;
  tokensPerTurn: number | null;
  costPerTurn: number | null;
  costPerConversation: number | null;
  costPerDay: number | null;
  costPerMonth: number | null;
}

export interface AgentSpendIncrease {
  id: string;
  scope: AgentSpendScope;
  amount: number;
  window: string;
  createdAtMs: number;
}

/** Spending gate view for the active provider and optional conversation. */
export interface AgentSpendView {
  profileId: string;
  paused: boolean;
  criticalConfirm: boolean;
  blocked: boolean;
  blockCode: string | null;
  blockMessage: string | null;
  needsConfirmation: boolean;
  confirmationMessage: string | null;
  limits: AgentSpendLimits;
  turn: AgentUsageTotals;
  conversation: AgentUsageTotals;
  day: AgentUsageTotals;
  month: AgentUsageTotals;
  warnings: AgentSpendWarning[];
  pendingRequests: number;
  increases: AgentSpendIncrease[];
}

export interface AgentSpendSettings {
  paused: boolean;
  criticalConfirm: boolean;
}

export const AGENT_SPEND_SCOPES: ReadonlyArray<{ value: AgentSpendScope; label: string; unit: "usd" | "count" }> = [
  { value: "requests_per_turn", label: "Requests per turn", unit: "count" },
  { value: "tokens_per_turn", label: "Tokens per turn", unit: "count" },
  { value: "cost_per_turn", label: "Cost per turn", unit: "usd" },
  { value: "cost_per_conversation", label: "Cost per conversation", unit: "usd" },
  { value: "cost_per_day", label: "Cost per day", unit: "usd" },
  { value: "cost_per_month", label: "Cost per month", unit: "usd" },
];

const MAX_COST_INCREASE_USD = 1_000_000;
const MAX_COUNT_INCREASE = 0xffffffff;

export function spendScopeLabel(scope: AgentSpendScope): string {
  return AGENT_SPEND_SCOPES.find((entry) => entry.value === scope)?.label ?? scope;
}

export type SpendIncreaseValidation =
  | { ok: true; amount: number }
  | { ok: false; error: string };

/**
 * Validate an operator-typed increase before asking the backend to apply it.
 * Cost increases are decimal dollars; request and token increases are whole
 * positive numbers. A leading currency symbol is accepted for convenience.
 */
export function validateSpendIncrease(scope: AgentSpendScope, raw: string): SpendIncreaseValidation {
  const entry = AGENT_SPEND_SCOPES.find((item) => item.value === scope);
  if (!entry) return { ok: false, error: "Choose a budget to increase." };
  const trimmed = raw.trim();
  if (!trimmed) return { ok: false, error: "Enter an increase amount." };
  if (entry.unit === "count" && trimmed.startsWith("$")) {
    return { ok: false, error: "Enter a whole number." };
  }
  const text = (entry.unit === "usd" ? trimmed.replace(/^\$/, "") : trimmed).replace(/,/g, "");
  if (!text) return { ok: false, error: "Enter an increase amount." };
  if (!/^(?:\d+\.?\d*|\.\d+)$/.test(text)) {
    return {
      ok: false,
      error: entry.unit === "usd" ? "Enter a dollar amount such as 0.50." : "Enter a whole number.",
    };
  }
  const amount = Number(text);
  if (!Number.isFinite(amount) || amount <= 0) {
    return { ok: false, error: "Enter an increase greater than zero." };
  }
  if (entry.unit === "usd") {
    if (amount > MAX_COST_INCREASE_USD) {
      return { ok: false, error: `A single increase cannot exceed $${MAX_COST_INCREASE_USD.toLocaleString("en-US")}.` };
    }
    return { ok: true, amount };
  }
  if (!Number.isInteger(amount)) {
    return { ok: false, error: "Enter a whole number." };
  }
  if (amount > MAX_COUNT_INCREASE) {
    return { ok: false, error: "The requested increase is too large." };
  }
  return { ok: true, amount };
}

export function formatSpendUsd(value: number | null): string {
  if (value === null) return "Not configured";
  const abs = Math.abs(value);
  const digits = abs > 0 && abs < 1 ? 4 : 2;
  return `${value < 0 ? "-" : ""}$${abs.toFixed(digits)}`;
}

export function formatSpendLimit(scope: AgentSpendScope, value: number | null): string {
  if (value === null) return "Not set";
  const entry = AGENT_SPEND_SCOPES.find((item) => item.value === scope);
  return entry?.unit === "usd" ? formatSpendUsd(value) : value.toLocaleString("en-US");
}

/** Short status line for the settings pane and dock budget banner. */
export function spendStatusSummary(view: AgentSpendView | null): string {
  if (!view) return "No active provider profile.";
  if (view.paused) return "Paused. No provider requests are sent until you resume.";
  if (view.blocked) return view.blockMessage ?? "Blocked by the usage policy.";
  if (view.needsConfirmation) return "The next provider request needs your confirmation.";
  if (view.pendingRequests > 0) {
    const word = view.pendingRequests === 1 ? "request is" : "requests are";
    return `${view.pendingRequests} provider ${word} in flight and reserved against your budgets.`;
  }
  return view.warnings.length > 0 ? view.warnings[0].message : "Within the configured usage policy.";
}

export function spendWarningCount(view: AgentSpendView | null): number {
  return view?.warnings.length ?? 0;
}

export function agentSpendStatus(sessionId: string | null): Promise<AgentSpendView | null> {
  if (!isTauri()) throw new Error("Open the desktop app to view AI agent spending.");
  return invoke<AgentSpendView | null>("agent_spend_status", { sessionId });
}

export function setAgentSpendPaused(paused: boolean): Promise<AgentSpendSettings> {
  if (!isTauri()) throw new Error("Open the desktop app to pause the AI agent.");
  return invoke<AgentSpendSettings>("agent_spend_set_paused", { paused });
}

export function setAgentSpendCriticalConfirm(enabled: boolean): Promise<AgentSpendSettings> {
  if (!isTauri()) throw new Error("Open the desktop app to change AI agent spending prompts.");
  return invoke<AgentSpendSettings>("agent_spend_set_critical_confirm", { enabled });
}

/**
 * Explicitly increase one budget counter for the current window. The caller
 * must pass `confirm: true` only after the operator explicitly confirms the
 * amount; the backend rejects unconfirmed increases.
 */
export function increaseAgentSpendBudget(
  sessionId: string | null,
  scope: AgentSpendScope,
  amount: number,
  confirm: boolean,
): Promise<AgentSpendView> {
  if (!isTauri()) throw new Error("Open the desktop app to change AI agent budgets.");
  return invoke<AgentSpendView>("agent_spend_increase", { sessionId, scope, amount, confirm });
}
