import type { AgentUsage, AgentUsageTotals } from "./desktop";

/** localStorage key for the Settings checkbox that hides the usage bar. */
export const AGENT_USAGE_VISIBLE_KEY = "sungrazer-ssh-agent-usage-visible-v1";

/** Local usage older than this is labelled stale in the bar and details. */
export const AGENT_USAGE_STALE_MS = 5 * 60_000;

/** Element ids the usage footer owns in index.html. */
export const agentUsageFooterElementIds = [
  "agent-usage-footer",
  "agent-usage-summary",
  "agent-usage-warning",
  "agent-usage-warning-badge",
  "agent-usage-refresh",
  "agent-usage-details-toggle",
  "agent-usage-collapse",
  "agent-usage-details",
] as const;

export type AgentUsageSeverity = "notice" | "caution" | "warning" | "critical" | "exhausted";
export type AgentUsageWarningSource = "key" | "quota" | "rate";

export interface AgentUsageWarning {
  source: AgentUsageWarningSource;
  label: string;
  remainingPercent: number;
  threshold: 50 | 25 | 10 | 5 | 0;
  severity: AgentUsageSeverity;
  message: string;
  assertive: boolean;
}

export interface AgentUsageFooterDeps {
  /** IPC wrapper for agent_usage: active provider snapshot, or null without a profile. */
  usage(sessionId: string | null, refresh: boolean): Promise<AgentUsage | null>;
  /** Current Settings visibility choice; false hides the whole footer. */
  visible(): boolean;
  /** The active SSH session id used for session-scoped totals. */
  activeSessionId?(): string | null;
  /** Used to discard a reply that belongs to a provider the user just changed away from. */
  activeProviderId?(): string | null;
  /** Injectable clock for deterministic countdown and age tests. */
  now?(): number;
}

export interface AgentUsageFooterHandle {
  dockOpened(): void;
  dockClosed(): void;
  sessionChanged(sessionId: string | null): void;
  turnStarted(): void;
  turnEnded(): void;
  providerChanged(providerId: string | null): void;
  setVisible(visible: boolean): void;
  /** Manual refresh (same as the Refresh button). */
  refresh(): Promise<void>;
  dispose(): void;
  currentUsage(): AgentUsage | null;
}

export function readAgentUsageVisible(): boolean {
  try {
    return localStorage.getItem(AGENT_USAGE_VISIBLE_KEY) !== "false";
  } catch {
    return true;
  }
}

export function writeAgentUsageVisible(visible: boolean): void {
  try {
    localStorage.setItem(AGENT_USAGE_VISIBLE_KEY, visible ? "true" : "false");
  } catch {
    // Storage can be unavailable in browser previews; the default stays visible.
  }
}

function clampPercent(value: number): number {
  if (!Number.isFinite(value)) return 0;
  return Math.min(100, Math.max(0, value));
}

function formatPercent(value: number): string {
  return `${Math.round(clampPercent(value))}%`;
}

/** Human-readable label for a canonical provider slug or display name. */
export function formatUsageProvider(provider: string): string {
  const trimmed = provider.trim();
  switch (trimmed.toLowerCase()) {
    case "openai":
      return "OpenAI";
    case "anthropic":
      return "Anthropic";
    case "openrouter":
      return "OpenRouter";
    case "opencode-go":
      return "OpenCode Go";
    case "custom":
      return "Custom provider";
    default:
      return trimmed;
  }
}

export function formatUsageCount(value: number | null): string {
  if (value === null) return "Not reported";
  return value.toLocaleString("en-US");
}

export function formatUsageUsd(value: number | null): string {
  if (value === null) return "Not reported";
  const abs = Math.abs(value);
  const digits = abs > 0 && abs < 1 ? 4 : 2;
  return `${value < 0 ? "-" : ""}$${abs.toFixed(digits)}`;
}

export function formatUsageCost(costUsd: number | null, estimated: boolean): string {
  if (costUsd === null) return "Not reported";
  const formatted = formatUsageUsd(costUsd);
  return estimated ? `≈${formatted} (estimated)` : formatted;
}

export function formatResetCountdown(resetMs: number | null, nowMs: number): string {
  if (resetMs === null) return "—";
  if (resetMs <= nowMs) return "resets now";
  const totalSeconds = Math.ceil((resetMs - nowMs) / 1000);
  if (totalSeconds < 60) return `resets in ${totalSeconds}s`;
  const totalMinutes = Math.floor(totalSeconds / 60);
  const seconds = totalSeconds % 60;
  if (totalMinutes < 60) return `resets in ${totalMinutes}m ${seconds}s`;
  const totalHours = Math.floor(totalMinutes / 60);
  const minutes = totalMinutes % 60;
  if (totalHours < 24) return `resets in ${totalHours}h ${minutes}m`;
  const days = Math.floor(totalHours / 24);
  const hours = totalHours % 24;
  return `resets in ${days}d ${hours}h`;
}

export function isUsageStale(updatedAtMs: number | null, nowMs: number): boolean {
  if (updatedAtMs === null) return false;
  return nowMs - updatedAtMs > AGENT_USAGE_STALE_MS;
}

export function formatUsageAge(updatedAtMs: number | null, nowMs: number): string {
  if (updatedAtMs === null) return "Update time not reported";
  const elapsed = Math.max(0, nowMs - updatedAtMs);
  const seconds = Math.floor(elapsed / 1000);
  if (seconds < 5) return "just now";
  if (seconds < 60) return `${seconds}s ago`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  const remainingMinutes = minutes % 60;
  if (hours < 24) return `${hours}h ${remainingMinutes}m ago`;
  return `${Math.floor(hours / 24)}d ago`;
}

function warningForPercent(percent: number): {
  threshold: 50 | 25 | 10 | 5 | 0;
  severity: AgentUsageSeverity;
  assertive: boolean;
} | null {
  if (percent <= 0) return { threshold: 0, severity: "exhausted", assertive: true };
  if (percent <= 5) return { threshold: 5, severity: "critical", assertive: true };
  if (percent <= 10) return { threshold: 10, severity: "warning", assertive: false };
  if (percent <= 25) return { threshold: 25, severity: "caution", assertive: false };
  if (percent <= 50) return { threshold: 50, severity: "notice", assertive: false };
  return null;
}

function warningMessage(label: string, percent: number, severity: AgentUsageSeverity): string {
  const shown = formatPercent(percent);
  switch (severity) {
    case "exhausted":
      return `${label} exhausted (0% remaining).`;
    case "critical":
      return `${label} critically low: ${shown} remaining.`;
    case "warning":
      return `${label} low: ${shown} remaining.`;
    case "caution":
      return `${label} warning: ${shown} remaining.`;
    default:
      return `${label} notice: ${shown} remaining.`;
  }
}

interface WarningCandidate {
  source: AgentUsageWarningSource;
  label: string;
  percent: number;
}

function warningCandidate(
  source: AgentUsageWarningSource,
  label: string,
  remaining: number | null,
  limit: number | null,
): WarningCandidate | null {
  if (remaining === null) return null;
  if (limit !== null && limit > 0) {
    return { source, label, percent: (remaining / limit) * 100 };
  }
  if (remaining <= 0) return { source, label, percent: 0 };
  return null;
}

/**
 * Pick the lowest reported remaining percent and classify it at 50/25/10/5/0.
 * A missing limit or balance never produces a warning; nothing is inferred.
 */
export function agentUsageWarning(usage: AgentUsage | null): AgentUsageWarning | null {
  if (!usage) return null;
  const candidates: Array<WarningCandidate | null> = [
    warningCandidate("key", "Key limit", usage.remainingUsd, usage.limitUsd),
    warningCandidate("quota", "Requests rate", usage.requestsRemaining, usage.requestsLimit),
    warningCandidate("quota", "Tokens rate", usage.tokensRemaining, usage.tokensLimit),
    ...usage.windows.map((window) => {
      if (!Number.isFinite(window.remainingPercent)) return null;
      return {
        source: "rate" as const,
        label: window.label.trim() || "Subscription window",
        percent: window.remainingPercent,
      };
    }),
  ];
  let lowest: WarningCandidate | null = null;
  for (const candidate of candidates) {
    if (!candidate) continue;
    if (lowest === null || candidate.percent < lowest.percent) lowest = candidate;
  }
  if (!lowest) return null;
  const classification = warningForPercent(lowest.percent);
  if (!classification) return null;
  const remainingPercent = clampPercent(lowest.percent);
  return {
    source: lowest.source,
    label: lowest.label,
    remainingPercent,
    threshold: classification.threshold,
    severity: classification.severity,
    message: warningMessage(lowest.label, remainingPercent, classification.severity),
    assertive: classification.assertive,
  };
}

export function agentUsageWarningKey(warning: AgentUsageWarning | null): string {
  if (!warning) return "";
  return `${warning.source}|${warning.label}|${warning.threshold}`;
}

interface SummaryMetric {
  percent: number | null;
  text: string;
}

export function formatUsageSummary(usage: AgentUsage | null, nowMs?: number): string {
  if (!usage) return "No active AI provider";
  const provider = formatUsageProvider(usage.provider) || "AI provider";
  const head = usage.model.trim() ? `${provider} · ${usage.model.trim()}` : provider;
  const keyText =
    usage.remainingUsd !== null
      ? usage.limitUsd !== null
        ? `Key limit: ${formatUsageUsd(usage.remainingUsd)} of ${formatUsageUsd(usage.limitUsd)} left`
        : `Key limit: ${formatUsageUsd(usage.remainingUsd)} left`
      : null;
  let metric: string;
  if (keyText !== null && usage.limitUsd === null) {
    metric = keyText;
  } else {
    const candidates: SummaryMetric[] = [];
    if (keyText !== null && usage.limitUsd !== null && usage.limitUsd > 0) {
      candidates.push({ percent: (usage.remainingUsd! / usage.limitUsd) * 100, text: keyText });
    }
    if (usage.requestsRemaining !== null) {
      candidates.push({
        percent:
          usage.requestsLimit !== null && usage.requestsLimit > 0
            ? (usage.requestsRemaining / usage.requestsLimit) * 100
            : null,
        text:
          usage.requestsLimit !== null
            ? `Requests rate: ${formatUsageCount(usage.requestsRemaining)} of ${formatUsageCount(usage.requestsLimit)} left`
            : `Requests rate: ${formatUsageCount(usage.requestsRemaining)} left`,
      });
    }
    if (usage.tokensRemaining !== null) {
      candidates.push({
        percent:
          usage.tokensLimit !== null && usage.tokensLimit > 0
            ? (usage.tokensRemaining / usage.tokensLimit) * 100
            : null,
        text:
          usage.tokensLimit !== null
            ? `Tokens rate: ${formatUsageCount(usage.tokensRemaining)} of ${formatUsageCount(usage.tokensLimit)} left`
            : `Tokens rate: ${formatUsageCount(usage.tokensRemaining)} left`,
      });
    }
    if (usage.windows.length > 0) {
      const lowest = usage.windows.reduce((best, window) =>
        clampPercent(window.remainingPercent) < clampPercent(best.remainingPercent) ? window : best,
      );
      const label = lowest.label.trim() || "Subscription window";
      candidates.push({
        percent: clampPercent(lowest.remainingPercent),
        text: `Lowest subscription window: ${formatPercent(lowest.remainingPercent)} (${label})`,
      });
    }
    const limited = candidates.filter(
      (candidate): candidate is SummaryMetric & { percent: number } => candidate.percent !== null,
    );
    const chosen =
      limited.length > 0
        ? limited.reduce((best, candidate) => (candidate.percent < best.percent ? candidate : best))
        : candidates[0];
    metric = chosen ? chosen.text : "No provider limits reported";
  }
  const stale = nowMs !== undefined && isUsageStale(usage.updatedAtMs, nowMs) ? " · stale" : "";
  return `${head} · ${metric}${stale}`;
}

interface TickerRef {
  element: HTMLElement;
  render(nowMs: number): string;
}

export function bindAgentUsageFooter(deps: AgentUsageFooterDeps): AgentUsageFooterHandle {
  const get = <T extends HTMLElement = HTMLElement>(id: string): T => {
    const element = document.getElementById(id);
    if (!element) {
      throw new Error(`The AI agent usage footer is missing the #${id} element.`);
    }
    return element as T;
  };

  const footer = get("agent-usage-footer");
  const summary = get("agent-usage-summary");
  const liveWarning = get("agent-usage-warning");
  const warningBadge = get("agent-usage-warning-badge");
  const refreshButton = get<HTMLButtonElement>("agent-usage-refresh");
  const detailsToggle = get<HTMLButtonElement>("agent-usage-details-toggle");
  const collapseButton = get<HTMLButtonElement>("agent-usage-collapse");
  const details = get("agent-usage-details");

  const clock = (): number => (deps.now ? deps.now() : Date.now());

  let visible = deps.visible();
  let dockOpen = false;
  let sessionId: string | null = null;
  let sessionInitialized = false;
  let providerId: string | null = null;
  let providerKnown = false;
  let usage: AgentUsage | null = null;
  let loaded = false;
  let loading = false;
  let refreshError: string | null = null;
  let seq = 0;
  let turnEpoch = 0;
  let detailsOpen = false;
  let collapsed = false;
  let lastWarningKey = "";
  let ticker: ReturnType<typeof setInterval> | null = null;
  let tickerRefs: TickerRef[] = [];

  function errorMessage(reason: unknown): string {
    return reason instanceof Error ? reason.message : String(reason);
  }

  function shouldFetch(): boolean {
    return dockOpen && visible;
  }

  function invalidate(): void {
    seq += 1;
    loading = false;
  }

  function stopTicker(): void {
    if (ticker !== null) {
      clearInterval(ticker);
      ticker = null;
    }
  }

  function summaryText(): string {
    if (!usage) {
      if (loading && !loaded) return "Loading usage…";
      if (refreshError) return "Usage unavailable";
      if (loaded) return "No active AI provider";
      return "Loading usage…";
    }
    const text = formatUsageSummary(usage, clock());
    return refreshError ? `${text} · refresh failed` : text;
  }

  function warningMarkup(): void {
    const warning = agentUsageWarning(usage);
    if (warning) {
      warningBadge.hidden = collapsed;
      warningBadge.textContent = `${Math.max(0, Math.round(warning.remainingPercent))}% left`;
      warningBadge.className = `agent-usage-warning-badge ${warning.severity}`;
      warningBadge.title = warning.message;
      liveWarning.setAttribute("role", warning.assertive ? "alert" : "status");
      liveWarning.setAttribute("aria-live", warning.assertive ? "assertive" : "polite");
      const key = agentUsageWarningKey(warning);
      if (key !== lastWarningKey) {
        lastWarningKey = key;
        liveWarning.textContent = warning.message;
      }
    } else {
      warningBadge.hidden = true;
      warningBadge.textContent = "";
      warningBadge.title = "";
      warningBadge.className = "agent-usage-warning-badge";
      liveWarning.setAttribute("role", "status");
      liveWarning.setAttribute("aria-live", "polite");
      if (lastWarningKey !== "") {
        lastWarningKey = "";
        liveWarning.textContent = "";
      }
    }
  }

  function appendSection(title: string): HTMLElement {
    const section = document.createElement("section");
    section.className = "agent-usage-section";
    const heading = document.createElement("h4");
    heading.className = "agent-usage-section-title";
    heading.textContent = title;
    section.append(heading);
    details.append(section);
    return section;
  }

  function appendNote(parent: HTMLElement, text: string, className = "agent-usage-note"): HTMLElement {
    const note = document.createElement("p");
    note.className = className;
    note.textContent = text;
    parent.append(note);
    return note;
  }

  function appendRow(parent: HTMLElement, label: string, value: string): HTMLElement {
    const row = document.createElement("div");
    row.className = "agent-usage-row";
    const name = document.createElement("span");
    name.className = "agent-usage-label";
    name.textContent = label;
    const cell = document.createElement("span");
    cell.className = "agent-usage-value";
    cell.textContent = value;
    row.append(name, cell);
    parent.append(row);
    return cell;
  }

  function appendResetRow(parent: HTMLElement, label: string, resetMs: number | null): void {
    const cell = appendRow(
      parent,
      label,
      resetMs === null ? "Not reported" : formatResetCountdown(resetMs, clock()),
    );
    if (resetMs !== null) {
      tickerRefs.push({ element: cell, render: (nowMs) => formatResetCountdown(resetMs, nowMs) });
    }
  }

  function appendTotalsRow(table: HTMLElement, label: string, totals: AgentUsageTotals): void {
    const row = document.createElement("tr");
    const heading = document.createElement("th");
    heading.scope = "row";
    heading.textContent = label;
    row.append(heading);
    const values = [
      formatUsageCount(totals.requests),
      formatUsageCount(totals.tools),
      formatUsageCount(totals.inputTokens),
      formatUsageCount(totals.outputTokens),
      formatUsageCount(totals.cachedTokens),
      formatUsageCost(totals.costUsd, totals.estimated),
    ];
    for (const [index, value] of values.entries()) {
      const cell = document.createElement("td");
      cell.textContent = value;
      if (index === values.length - 1 && totals.estimated) cell.className = "estimated";
      row.append(cell);
    }
    table.append(row);
  }

  function renderDetails(): void {
    tickerRefs = [];
    details.replaceChildren();
    if (refreshError) {
      appendNote(details, `Could not load usage: ${refreshError}`, "agent-usage-error");
    }
    if (!usage) {
      if (!refreshError) {
        appendNote(details, loaded ? "No active AI provider" : "Loading usage…");
      }
      return;
    }

    const heading = document.createElement("p");
    heading.className = "agent-usage-active";
    const provider = formatUsageProvider(usage.provider) || "AI provider";
    heading.textContent = `${usage.model.trim() ? `${provider} · ${usage.model.trim()}` : provider} · `;
    const age = document.createElement("span");
    age.className = "agent-usage-age";
    const updatedAtMs = usage.updatedAtMs;
    age.textContent = formatUsageAge(updatedAtMs, clock());
    heading.append(age);
    tickerRefs.push({ element: age, render: (nowMs) => formatUsageAge(updatedAtMs, nowMs) });
    details.append(heading);

    const limits = appendSection("Key limit (provider-reported)");
    appendRow(limits, "Remaining", formatUsageUsd(usage.remainingUsd));
    appendRow(limits, "Limit", formatUsageUsd(usage.limitUsd));

    const quota = appendSection("Request and token rates (provider-reported)");
    const requestsRemaining =
      usage.requestsRemaining === null
        ? "Not reported"
        : usage.requestsLimit === null
          ? `${formatUsageCount(usage.requestsRemaining)} remaining`
          : `${formatUsageCount(usage.requestsRemaining)} of ${formatUsageCount(usage.requestsLimit)} remaining`;
    appendRow(quota, "Requests remaining", requestsRemaining);
    appendRow(quota, "Requests limit", formatUsageCount(usage.requestsLimit));
    appendResetRow(quota, "Requests reset", usage.requestsResetMs);
    const tokensRemaining =
      usage.tokensRemaining === null
        ? "Not reported"
        : usage.tokensLimit === null
          ? `${formatUsageCount(usage.tokensRemaining)} remaining`
          : `${formatUsageCount(usage.tokensRemaining)} of ${formatUsageCount(usage.tokensLimit)} remaining`;
    appendRow(quota, "Tokens remaining", tokensRemaining);
    appendRow(quota, "Tokens limit", formatUsageCount(usage.tokensLimit));
    appendResetRow(quota, "Tokens reset", usage.tokensResetMs);

    const rates = appendSection("Subscription windows (provider-reported)");
    if (usage.windows.length === 0) {
      appendNote(rates, "No subscription windows reported.");
    } else {
      for (const window of usage.windows) {
        const label = window.label.trim() || "Subscription window";
        const percent = clampPercent(window.remainingPercent);
        const resetText =
          window.resetMs === null ? "reset time not reported" : formatResetCountdown(window.resetMs, clock());
        const row = document.createElement("div");
        row.className = "agent-usage-window";
        const top = document.createElement("div");
        top.className = "agent-usage-window-head";
        const name = document.createElement("span");
        name.className = "agent-usage-label";
        name.textContent = label;
        const value = document.createElement("span");
        value.className = "agent-usage-value";
        value.textContent = `${formatPercent(percent)} remaining · ${resetText}`;
        if (window.resetMs !== null) {
          const resetMs = window.resetMs;
          tickerRefs.push({
            element: value,
            render: (nowMs) => `${formatPercent(percent)} remaining · ${formatResetCountdown(resetMs, nowMs)}`,
          });
        }
        top.append(name, value);
        const meter = document.createElement("span");
        meter.className = "agent-usage-meter";
        meter.setAttribute("role", "progressbar");
        meter.setAttribute("aria-label", `${label} remaining`);
        meter.setAttribute("aria-valuemin", "0");
        meter.setAttribute("aria-valuemax", "100");
        meter.setAttribute("aria-valuenow", String(Math.round(percent)));
        const fill = document.createElement("span");
        fill.className = "agent-usage-meter-fill";
        fill.style.width = `${percent}%`;
        meter.append(fill);
        row.append(top, meter);
        rates.append(row);
      }
    }

    const totalsSection = appendSection("Local usage totals (estimated costs marked)");
    const table = document.createElement("table");
    table.className = "agent-usage-table";
    table.setAttribute("aria-label", "Local usage totals");
    const head = document.createElement("thead");
    const headRow = document.createElement("tr");
    for (const label of ["Period", "Requests", "Tools", "Input tokens", "Output tokens", "Cached tokens", "Cost"]) {
      const cell = document.createElement("th");
      cell.scope = "col";
      cell.textContent = label;
      headRow.append(cell);
    }
    head.append(headRow);
    const body = document.createElement("tbody");
    appendTotalsRow(body, "Turn", usage.turn);
    appendTotalsRow(body, "Conversation", usage.conversation);
    appendTotalsRow(body, "Session", usage.session);
    appendTotalsRow(body, "Day (UTC)", usage.day);
    appendTotalsRow(body, "Month (UTC)", usage.month);
    table.append(head, body);
    totalsSection.append(table);
    appendNote(
      totalsSection,
      "Costs marked estimated are local estimates, not provider billing. “Not reported” means the value was not supplied.",
    );
  }

  function needsTicker(): boolean {
    return dockOpen && visible && usage !== null;
  }

  function syncTicker(): void {
    if (needsTicker()) {
      if (ticker === null) ticker = setInterval(tick, 1000);
    } else {
      stopTicker();
    }
  }

  function tick(): void {
    if (!needsTicker()) {
      stopTicker();
      return;
    }
    const now = clock();
    for (const ref of tickerRefs) {
      ref.element.textContent = ref.render(now);
    }
    summary.textContent = summaryText();
  }

  function render(): void {
    footer.hidden = !visible;
    footer.classList.toggle("collapsed", collapsed);
    summary.textContent = summaryText();
    summary.title = refreshError ?? "";
    refreshButton.disabled = loading;
    refreshButton.hidden = collapsed;
    detailsToggle.hidden = collapsed;
    detailsToggle.setAttribute("aria-expanded", String(detailsOpen && !collapsed));
    const detailsLabel = detailsOpen ? "Hide usage details" : "Show usage details";
    detailsToggle.title = detailsLabel;
    detailsToggle.setAttribute("aria-label", detailsLabel);
    collapseButton.setAttribute("aria-expanded", String(!collapsed));
    const collapseLabel = collapsed ? "Expand usage bar" : "Collapse usage bar";
    collapseButton.title = collapseLabel;
    collapseButton.setAttribute("aria-label", collapseLabel);
    details.hidden = !detailsOpen || collapsed;
    warningMarkup();
    renderDetails();
    syncTicker();
  }

  async function load(manual: boolean): Promise<void> {
    if (!shouldFetch()) return;
    const token = ++seq;
    const requestSession = sessionId;
    const requestEpoch = turnEpoch;
    const requestProvider = providerKnown ? providerId : null;
    loading = true;
    refreshError = null;
    render();
    try {
      const result = await deps.usage(requestSession, manual);
      if (token !== seq) return;
      if (requestSession !== sessionId || requestEpoch !== turnEpoch) return;
      if (requestProvider !== null && result !== null && result.profileId !== requestProvider) return;
      if (result !== null) {
        const activeProvider = deps.activeProviderId ? deps.activeProviderId() : null;
        if (activeProvider !== null && result.profileId !== activeProvider) return;
        if (providerKnown && providerId === null) return;
      }
      if (!shouldFetch()) return;
      usage = result;
      loaded = true;
      refreshError = null;
      if (result) {
        providerId = result.profileId;
        providerKnown = true;
      }
    } catch (reason) {
      if (token !== seq) return;
      if (requestSession !== sessionId || requestEpoch !== turnEpoch) return;
      if (!shouldFetch()) return;
      refreshError = errorMessage(reason);
      loaded = true;
    } finally {
      if (token === seq) {
        loading = false;
        render();
      }
    }
  }

  function dockOpened(): void {
    if (dockOpen) return;
    dockOpen = true;
    if (deps.activeSessionId) {
      const next = deps.activeSessionId();
      if (next !== sessionId || !sessionInitialized) {
        sessionId = next;
        sessionInitialized = true;
      }
    }
    refreshError = null;
    render();
    if (shouldFetch()) void load(false);
  }

  function dockClosed(): void {
    if (!dockOpen) return;
    dockOpen = false;
    invalidate();
    stopTicker();
    render();
  }

  function sessionChanged(next: string | null): void {
    if (sessionInitialized && next === sessionId) return;
    sessionInitialized = true;
    if (next === sessionId) return;
    sessionId = next;
    invalidate();
    usage = null;
    loaded = false;
    refreshError = null;
    lastWarningKey = "";
    stopTicker();
    render();
    if (shouldFetch()) void load(false);
  }

  function turnStarted(): void {
    turnEpoch += 1;
    invalidate();
    render();
  }

  function turnEnded(): void {
    turnEpoch += 1;
    invalidate();
    render();
    if (shouldFetch()) void load(false);
  }

  function providerChanged(next: string | null): void {
    const normalized = next ?? null;
    if (providerKnown && normalized === providerId) return;
    providerKnown = true;
    providerId = normalized;
    invalidate();
    usage = null;
    loaded = false;
    refreshError = null;
    lastWarningKey = "";
    stopTicker();
    render();
    if (shouldFetch()) void load(false);
  }

  function setVisible(next: boolean): void {
    if (visible === next) return;
    visible = next;
    if (!visible) {
      invalidate();
      stopTicker();
    }
    render();
    if (visible && shouldFetch()) void load(false);
  }

  function manualRefresh(): Promise<void> {
    return load(true);
  }

  function dispose(): void {
    dockOpen = false;
    invalidate();
    stopTicker();
  }

  refreshButton.addEventListener("click", () => {
    void load(true);
  });
  detailsToggle.addEventListener("click", () => {
    detailsOpen = !detailsOpen;
    render();
  });
  collapseButton.addEventListener("click", () => {
    collapsed = !collapsed;
    if (collapsed) detailsOpen = false;
    render();
  });

  render();

  return {
    dockOpened,
    dockClosed,
    sessionChanged,
    turnStarted,
    turnEnded,
    providerChanged,
    setVisible,
    refresh: manualRefresh,
    dispose,
    currentUsage: () => usage,
  };
}
