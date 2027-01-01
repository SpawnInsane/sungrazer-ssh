import {
  AGENT_SPEND_SCOPES,
  formatSpendLimit,
  spendStatusSummary,
  validateSpendIncrease,
  type AgentSpendScope,
  type AgentSpendSettings,
  type AgentSpendView,
} from "./agent-budget";

/** Element ids the budget controls own in index.html. */
export const agentBudgetElementIds = [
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
] as const;

export interface AgentBudgetDeps {
  status(sessionId: string | null): Promise<AgentSpendView | null>;
  setPaused(paused: boolean): Promise<AgentSpendSettings>;
  setCriticalConfirm(enabled: boolean): Promise<AgentSpendSettings>;
  increase(
    sessionId: string | null,
    scope: AgentSpendScope,
    amount: number,
    confirm: boolean,
  ): Promise<AgentSpendView>;
  confirm?(message: string): boolean;
  activeSessionId?(): string | null;
}

export interface AgentBudgetHandle {
  refresh(): Promise<void>;
  dockOpened(): void;
  dockClosed(): void;
  sessionChanged(sessionId: string | null): void;
  turnStarted(): void;
  turnEnded(): void;
  providerChanged(providerId: string | null): void;
  dispose(): void;
  currentView(): AgentSpendView | null;
}

export interface SpendStatusAccessibility {
  role: "status" | "alert";
  live: "polite" | "assertive";
}

/**
 * Critical blocks and exhausted or critical budget warnings are announced
 * assertively; routine status and ordinary warnings stay polite.
 */
export function spendStatusAccessibility(
  view: AgentSpendView | null,
  error = false,
): SpendStatusAccessibility {
  const urgent =
    error ||
    Boolean(view?.blocked) ||
    Boolean(view?.warnings.some((warning) => warning.critical || warning.exhausted));
  return urgent
    ? { role: "alert", live: "assertive" }
    : { role: "status", live: "polite" };
}

/** Explicit confirmation text shown before an operator-approved increase. */
export function confirmBudgetIncreaseMessage(scope: AgentSpendScope, amount: number): string {
  const formatted = formatSpendLimit(scope, amount);
  return `Increase the ${spendScopeLabelLower(scope)} budget by ${formatted}? This adds a one-time allowance for the current window.`;
}

function spendScopeLabelLower(scope: AgentSpendScope): string {
  return (AGENT_SPEND_SCOPES.find((entry) => entry.value === scope)?.label ?? scope).toLowerCase();
}

function errorMessage(reason: unknown): string {
  return reason instanceof Error ? reason.message : String(reason);
}

export function bindAgentBudgetControls(deps: AgentBudgetDeps): AgentBudgetHandle {
  const get = <T extends HTMLElement = HTMLElement>(id: string): T => {
    const element = document.getElementById(id);
    if (!element) {
      throw new Error(`AI agent budget controls are missing the #${id} element.`);
    }
    return element as T;
  };

  const statusLine = get("agent-budget-status");
  const pauseButton = get<HTMLButtonElement>("agent-budget-pause");
  const settingsStatus = get("agent-budget-settings-status");
  const pausedCheckbox = get<HTMLInputElement>("agent-budget-paused");
  const criticalCheckbox = get<HTMLInputElement>("agent-budget-critical-confirm");
  const scopeSelect = get<HTMLSelectElement>("agent-budget-scope");
  const amountInput = get<HTMLInputElement>("agent-budget-amount");
  const amountHint = get("agent-budget-amount-hint");
  const increaseButton = get<HTMLButtonElement>("agent-budget-increase");
  const warningsList = get("agent-budget-warnings");
  const increasesList = get("agent-budget-increases");

  const confirm = deps.confirm ?? ((message: string) => window.confirm(message));

  let view: AgentSpendView | null = null;
  let settings: AgentSpendSettings = { paused: false, criticalConfirm: false };
  let initialized = false;
  let statusError: string | null = null;
  let notice: string | null = null;
  let noticeError = false;
  let pending: "pause" | "critical" | "increase" | null = null;
  let seq = 0;
  let disposed = false;
  let sessionId: string | null = deps.activeSessionId ? deps.activeSessionId() : null;

  function renderScopeOptions(): void {
    const options = AGENT_SPEND_SCOPES.map((entry) => {
      const option = document.createElement("option");
      option.value = entry.value;
      option.textContent = entry.label;
      return option;
    });
    scopeSelect.replaceChildren(...options);
    scopeSelect.value = AGENT_SPEND_SCOPES[0].value;
    renderScopeHint();
  }

  function renderScopeHint(): void {
    const entry = AGENT_SPEND_SCOPES.find((item) => item.value === scopeSelect.value);
    if (entry?.unit === "usd") {
      amountInput.placeholder = "0.50";
      amountHint.textContent = "Enter dollars, for example 0.50 or 25.";
    } else {
      amountInput.placeholder = "5";
      amountHint.textContent = "Enter a whole number, for example 5.";
    }
  }

  function renderStatus(): void {
    let text: string;
    if (statusError) {
      text = `Could not load spending status: ${statusError}`;
    } else if (notice) {
      text = notice;
    } else if (!initialized) {
      text = "Loading spending status…";
    } else {
      text = spendStatusSummary(view);
    }
    const a11y = spendStatusAccessibility(view, noticeError || Boolean(statusError));
    for (const line of [statusLine, settingsStatus]) {
      line.setAttribute("role", a11y.role);
      line.setAttribute("aria-live", a11y.live);
      line.setAttribute("aria-atomic", "true");
      if (line.textContent !== text) line.textContent = text;
    }
  }

  function renderPause(): void {
    const paused = settings.paused;
    pauseButton.textContent = paused ? "Resume agent" : "Pause agent";
    pauseButton.setAttribute("aria-pressed", String(paused));
    pauseButton.setAttribute(
      "aria-label",
      paused ? "Resume the AI agent provider requests" : "Pause the AI agent provider requests",
    );
    pauseButton.disabled = pending !== null;
    pausedCheckbox.checked = paused;
    pausedCheckbox.disabled = pending !== null;
  }

  function renderCritical(): void {
    criticalCheckbox.checked = settings.criticalConfirm;
    criticalCheckbox.disabled = pending !== null;
  }

  function renderWarnings(): void {
    const warnings = view?.warnings ?? [];
    const rows = warnings.map((warning) => {
      const row = document.createElement("p");
      row.className = `agent-budget-warning${warning.critical || warning.exhausted ? " critical" : ""}`;
      row.textContent = `${warning.message}${warning.estimated ? " (estimated)" : ""}`;
      return row;
    });
    warningsList.replaceChildren(...rows);
  }

  function renderIncreases(): void {
    const increases = view?.increases ?? [];
    const rows = increases.map((increase) => {
      const row = document.createElement("p");
      row.className = "agent-budget-increase";
      row.textContent = `${spendScopeLabelLower(increase.scope)} increased by ${formatSpendLimit(
        increase.scope,
        increase.amount,
      )} (${increase.window}).`;
      return row;
    });
    increasesList.replaceChildren(...rows);
  }

  function renderActions(): void {
    increaseButton.disabled = pending !== null;
    scopeSelect.disabled = pending !== null;
    amountInput.disabled = pending !== null;
  }

  function render(): void {
    renderStatus();
    renderPause();
    renderCritical();
    renderActions();
    renderWarnings();
    renderIncreases();
  }

  function applyView(next: AgentSpendView | null): void {
    view = next;
    initialized = true;
    if (next) {
      settings = { paused: next.paused, criticalConfirm: next.criticalConfirm };
    }
    render();
  }

  function setNotice(text: string | null, error = false): void {
    notice = text;
    noticeError = error;
    renderStatus();
  }

  async function load(clearNotice: boolean): Promise<void> {
    if (disposed) return;
    if (clearNotice) {
      notice = null;
      noticeError = false;
    }
    const token = ++seq;
    statusError = null;
    renderStatus();
    try {
      const result = await deps.status(sessionId);
      if (token !== seq) return;
      view = result;
      initialized = true;
      statusError = null;
      if (result) {
        settings = { paused: result.paused, criticalConfirm: result.criticalConfirm };
      }
    } catch (reason) {
      if (token !== seq) return;
      statusError = errorMessage(reason);
      initialized = true;
      view = null;
      settings = { paused: false, criticalConfirm: false };
    }
    if (token !== seq) return;
    render();
  }

  async function togglePaused(next: boolean): Promise<void> {
    if (pending) return;
    pending = "pause";
    notice = null;
    noticeError = false;
    render();
    try {
      const result = await deps.setPaused(next);
      settings = { paused: result.paused, criticalConfirm: result.criticalConfirm };
      if (view) view = { ...view, paused: result.paused, criticalConfirm: result.criticalConfirm };
      setNotice(
        result.paused
          ? "AI agent paused. No provider requests are sent until you resume."
          : "AI agent resumed.",
      );
      await load(false);
    } catch (reason) {
      setNotice(errorMessage(reason), true);
      renderPause();
    } finally {
      pending = null;
      render();
    }
  }

  async function toggleCritical(next: boolean): Promise<void> {
    if (pending) return;
    pending = "critical";
    notice = null;
    noticeError = false;
    render();
    try {
      const result = await deps.setCriticalConfirm(next);
      settings = { paused: result.paused, criticalConfirm: result.criticalConfirm };
      if (view) view = { ...view, paused: result.paused, criticalConfirm: result.criticalConfirm };
      setNotice(
        result.criticalConfirm
          ? "Critical budget warnings will ask for confirmation before the next provider request."
          : "Critical budget warnings will not ask for confirmation.",
      );
      await load(false);
    } catch (reason) {
      setNotice(errorMessage(reason), true);
      renderCritical();
    } finally {
      pending = null;
      render();
    }
  }

  async function increase(): Promise<void> {
    if (pending) return;
    const scope = scopeSelect.value as AgentSpendScope;
    const validation = validateSpendIncrease(scope, amountInput.value);
    if (!validation.ok) {
      amountInput.setAttribute("aria-invalid", "true");
      setNotice(validation.error, true);
      return;
    }
    amountInput.setAttribute("aria-invalid", "false");
    if (!confirm(confirmBudgetIncreaseMessage(scope, validation.amount))) {
      setNotice("Budget increase cancelled.");
      return;
    }
    pending = "increase";
    notice = null;
    noticeError = false;
    render();
    const token = ++seq;
    const requestSession = sessionId;
    try {
      const next = await deps.increase(requestSession, scope, validation.amount, true);
      if (disposed || requestSession !== sessionId) return;
      if (token !== seq) {
        await load(false);
        return;
      }
      amountInput.value = "";
      applyView(next);
      setNotice(
        `Increased ${spendScopeLabelLower(scope)} by ${formatSpendLimit(scope, validation.amount)}.`,
      );
    } catch (reason) {
      if (disposed || requestSession !== sessionId || token !== seq) return;
      setNotice(errorMessage(reason), true);
    } finally {
      pending = null;
      render();
    }
  }

  async function refresh(): Promise<void> {
    if (deps.activeSessionId) sessionId = deps.activeSessionId();
    await load(true);
  }

  function dockOpened(): void {
    if (deps.activeSessionId) sessionId = deps.activeSessionId();
    void load(true);
  }

  function dockClosed(): void {
    // Keep the last view; the next open refreshes it.
  }

  function sessionChanged(next: string | null): void {
    if (next === sessionId) return;
    sessionId = next;
    void load(true);
  }

  function turnStarted(): void {
    // The backend view reports in-flight reservations; the next status refresh picks them up.
  }

  function turnEnded(): void {
    void load(false);
  }

  function providerChanged(_providerId: string | null): void {
    void load(true);
  }

  function dispose(): void {
    disposed = true;
    seq += 1;
  }

  function currentView(): AgentSpendView | null {
    return view;
  }

  pauseButton.addEventListener("click", () => {
    void togglePaused(!settings.paused);
  });
  pausedCheckbox.addEventListener("change", () => {
    void togglePaused(pausedCheckbox.checked);
  });
  criticalCheckbox.addEventListener("change", () => {
    void toggleCritical(criticalCheckbox.checked);
  });
  scopeSelect.addEventListener("change", () => {
    amountInput.setAttribute("aria-invalid", "false");
    renderScopeHint();
  });
  increaseButton.addEventListener("click", () => {
    void increase();
  });

  renderScopeOptions();
  render();

  return {
    refresh,
    dockOpened,
    dockClosed,
    sessionChanged,
    turnStarted,
    turnEnded,
    providerChanged,
    dispose,
    currentView,
  };
}
