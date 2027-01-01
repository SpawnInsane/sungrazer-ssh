import type { AgentAuditEntryView } from "./desktop";
import { errorMessage } from "./agent-scope";

/** Maximum number of decisions the local audit history keeps. */
export const AUDIT_HISTORY_LIMIT = 200;

export function auditTargetLabel(target: AgentAuditEntryView["target"]): string {
  return target === "mcp" ? "MCP" : "Agent";
}

export function auditOutcomeLabel(outcome: AgentAuditEntryView["outcome"]): string {
  if (outcome === "auto") return "auto-allowed";
  if (outcome === "approved") return "approved";
  return "denied";
}

/** Deterministic UTC timestamp for one history row. */
export function formatAuditTime(timeMs: number): string {
  const date = new Date(timeMs);
  if (!Number.isFinite(timeMs) || Number.isNaN(date.getTime())) return "Unknown time";
  return `${date.toISOString().slice(0, 19).replace("T", " ")} UTC`;
}

/**
 * One-line text for a history row. Every piece is a fixed code, a timestamp,
 * or a backend pseudonym; the audit file never carries command text, output,
 * names, or other free-form strings.
 */
export function formatAuditEntry(entry: AgentAuditEntryView): string {
  const parts = [
    formatAuditTime(entry.timeMs),
    auditTargetLabel(entry.target),
    entry.tool,
    auditOutcomeLabel(entry.outcome),
    entry.source,
    `category ${entry.category}`,
    `rules ${entry.ruleCodes.length ? entry.ruleCodes.join(", ") : "none"}`,
  ];
  if (entry.session) parts.push(`session ${entry.session}`);
  if (entry.client) parts.push(`client ${entry.client}`);
  return parts.join(" · ");
}

export interface AgentAuditDeps {
  history: () => Promise<AgentAuditEntryView[]>;
  clear: () => Promise<AgentAuditEntryView[]>;
}

type ElementLike = HTMLElement & {
  type: string;
  disabled: boolean;
  textContent: string | null;
  className: string;
  children: ElementLike[];
  replaceChildren(...nodes: ElementLike[]): void;
  append(...nodes: ElementLike[]): void;
};

function required(id: string): ElementLike {
  const element = document.getElementById(id) as ElementLike | null;
  if (!element) throw new Error(`AI access settings are missing the #${id} element.`);
  return element;
}

function newestFirst(entries: AgentAuditEntryView[]): AgentAuditEntryView[] {
  return [...entries].sort((left, right) => right.timeMs - left.timeMs);
}

export function bindAgentAuditHistory(deps: AgentAuditDeps) {
  const refreshButton = required("agent-audit-refresh") as unknown as HTMLButtonElement & ElementLike;
  const clearButton = required("agent-audit-clear") as unknown as HTMLButtonElement & ElementLike;
  const list = required("agent-audit-list");
  const statusLine = required("agent-audit-status");

  let entries: AgentAuditEntryView[] = [];

  function setStatus(text: string, error = false): void {
    statusLine.textContent = text;
    statusLine.classList.toggle("form-error", error);
  }

  function render(): void {
    list.replaceChildren();
    if (!entries.length) {
      const empty = document.createElement("p") as unknown as ElementLike;
      empty.textContent = "No decisions recorded yet.";
      list.append(empty);
      return;
    }
    for (const entry of newestFirst(entries)) {
      const row = document.createElement("div") as unknown as ElementLike;
      row.className = "agent-audit-row";
      row.textContent = formatAuditEntry(entry);
      list.append(row);
    }
  }

  async function refresh(): Promise<void> {
    refreshButton.disabled = true;
    try {
      entries = await deps.history();
      render();
      const count = entries.length;
      setStatus(
        count === 0
          ? "No recorded decisions."
          : `${count} recorded decision${count === 1 ? "" : "s"} (the newest ${AUDIT_HISTORY_LIMIT} are kept).`,
      );
    } catch (reason) {
      setStatus(errorMessage(reason), true);
    } finally {
      refreshButton.disabled = false;
    }
  }

  refreshButton.addEventListener("click", () => {
    void refresh();
  });

  clearButton.addEventListener("click", async () => {
    clearButton.disabled = true;
    try {
      entries = await deps.clear();
      render();
      setStatus("Cleared the local audit history.");
    } catch (reason) {
      setStatus(errorMessage(reason), true);
    } finally {
      clearButton.disabled = false;
    }
  });

  return { refresh, render };
}
