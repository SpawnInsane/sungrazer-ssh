import type {
  AgentDeviceIdentity,
  AgentEvent,
  AgentPolicySummary,
  AgentStatus,
  AgentThreadView,
  ApprovalDecision,
  McpPendingApproval,
} from "./desktop";
import { renderMarkdownHtml } from "./markdown";

export interface AgentDockAttachment {
  id: string;
  name: string;
  kind: string;
}

export interface AgentDockUsageHooks {
  opened?(): void;
  closed?(): void;
  sessionChanged?(sessionId: string | null): void;
  turnStarted?(): void;
  turnEnded?(): void;
  statusChanged?(providerId: string | null): void;
}

export interface AgentDockDeps {
  chat(threadId: string, message: string, onEvent: (event: AgentEvent) => void): Promise<void>;
  cancel(threadId: string): Promise<void>;
  newConversation(threadId: string): Promise<void>;
  approve(requestId: string, decision: ApprovalDecision): Promise<void>;
  status(): Promise<AgentStatus>;
  deviceIdentity(sessionId: string): Promise<AgentDeviceIdentity>;
  setPlatformOverride(sessionId: string, platform: string | null): Promise<AgentDeviceIdentity>;
  attachSessions(sessions: AgentDockAttachment[]): Promise<AgentThreadView>;
  threadForSession(sessionId: string): Promise<AgentThreadView | null>;
  sessionEnded(sessionId: string): Promise<void>;
  activeSession(): AgentDockAttachment | null;
  openSessions(): AgentDockAttachment[];
  mcpPendingApprovals(): Promise<McpPendingApproval[]>;
  approveMcp(requestId: string, decision: ApprovalDecision): Promise<void>;
  openExternalUrl(url: string): Promise<void>;
  /** Optional usage footer lifecycle hooks; absent keeps the dock standalone. */
  usage?: AgentDockUsageHooks;
}

export interface AgentDockHandle {
  open(): void;
  close(): void;
  toggle(): void;
  refreshStatus(): Promise<void>;
  tabChanged(): void;
  sessionEnded(sessionId: string): void;
  mcpApprovalRequested(info: McpPendingApproval): void;
  mcpApprovalResolved(id: string): void;
}

export interface AgentDockBadge {
  hidden: boolean;
  text: string;
  auto: boolean;
}

export interface AgentDockComposerState {
  sendDisabled: boolean;
  stopHidden: boolean;
  inputDisabled: boolean;
}

export type AgentDockEventOp =
  | { kind: "text"; text: string }
  | { kind: "toolStart"; id: string; tool: string; summary: string; statusLabel: string }
  | {
      kind: "approvalRequest";
      id: string;
      callId: string;
      command: string;
      sessionId: string;
      sessionName: string;
      source: "agent" | "mcp";
      category: string;
      rule: string | null;
      reason: string;
      expiresAtMs: number;
      choices: ApprovalDecision[];
    }
  | { kind: "toolEnd"; id: string; status: string; statusLabel: string; output: string | null }
  | { kind: "turnComplete"; cancelled: boolean }
  | { kind: "error"; message: string };

interface ToolCard {
  card: HTMLElement;
  state: HTMLElement;
}

interface PendingApproval {
  requestId: string;
  callId: string;
  sessionId: string;
  sessionName: string;
  card: HTMLElement;
  buttons: HTMLButtonElement[];
}

interface PendingMcpApproval {
  info: McpPendingApproval;
  card: HTMLElement;
  buttons: HTMLButtonElement[];
  state: HTMLElement;
}

interface ThreadUi {
  threadId: string;
  sessions: AgentDockAttachment[];
  nodes: HTMLElement[];
  toolCards: Map<string, ToolCard>;
  pendingApprovals: Map<string, PendingApproval>;
  identities: Map<string, AgentDeviceIdentity>;
  identityPending: Set<string>;
  overridePending: Set<string>;
  busy: boolean;
  epoch: number;
}

const SESSION_ENDED_NOTICE =
  "The attached session ended. Attach to an active SSH tab to continue.";

const AGENT_APPROVAL_CHOICES: ApprovalDecision[] = [
  "once",
  "task",
  "conversation",
  "15min",
  "session",
  "deny",
];
const MCP_APPROVAL_CHOICES: ApprovalDecision[] = ["once", "15min", "deny"];
const ONE_SHOT_APPROVAL_CHOICES: ApprovalDecision[] = ["once", "deny"];

export const AGENT_DOCK_MIN_WIDTH = 280;
export const AGENT_DOCK_MAX_WIDTH = 560;

/** Keeps the dock wide enough to read while leaving terminal columns on screen. */
export function clampAgentDockWidth(width: number, viewport = 1280): number {
  const maximum = Math.max(AGENT_DOCK_MIN_WIDTH, Math.min(AGENT_DOCK_MAX_WIDTH, Math.round(viewport * 0.45)));
  const value = Number.isFinite(width) ? Math.round(width) : AGENT_DOCK_MIN_WIDTH;
  return Math.min(Math.max(value, AGENT_DOCK_MIN_WIDTH), maximum);
}

/**
 * Usage confirmation, sensitive-output preview and saved-device connection
 * approvals are one-shot: the operator can allow the next request once or deny
 * it, never grant a longer-lived allow. Other categories keep the choices
 * supplied by the caller.
 */
export function agentApprovalChoices(
  category: string,
  choices: ApprovalDecision[] | undefined,
  fallback: ApprovalDecision[],
): ApprovalDecision[] {
  const normalized = category.trim().toLowerCase();
  if (
    normalized === "usage" ||
    normalized === "sensitive-output" ||
    normalized.startsWith("connection_")
  ) {
    return [...ONE_SHOT_APPROVAL_CHOICES];
  }
  return choices && choices.length > 0 ? [...choices] : [...fallback];
}

const APPROVAL_DECISION_LABELS: Record<string, string> = {
  once: "Run once",
  task: "Allow for this task",
  conversation: "Allow for this conversation",
  "15min": "Allow for 15 minutes",
  session: "Allow for this session",
  deny: "Deny",
};

function approvalSourceLabel(source: "agent" | "mcp"): string {
  return source === "mcp" ? "MCP client" : "AI Agent";
}

function formatApprovalExpiry(expiresAtMs: number): string {
  if (!Number.isFinite(expiresAtMs) || expiresAtMs <= 0) return "unknown";
  try {
    return new Date(expiresAtMs).toISOString();
  } catch {
    return "unknown";
  }
}

function appendApprovalMetadata(
  card: HTMLElement,
  source: "agent" | "mcp",
  sessionName: string,
  category: string,
  rule: string | null,
  reason: string,
  expiresAtMs: number,
): void {
  const device = document.createElement("div");
  device.className = "agent-approval-device";
  device.textContent = `Session: ${sessionName}`;

  const sourceElement = document.createElement("div");
  sourceElement.className = "agent-approval-source";
  sourceElement.textContent = `Source: ${approvalSourceLabel(source)}`;

  const categoryElement = document.createElement("div");
  categoryElement.className = "agent-approval-category";
  categoryElement.textContent = `Category: ${category}`;

  const ruleElement = document.createElement("div");
  ruleElement.className = "agent-approval-rule";
  ruleElement.textContent = `Rule: ${rule ?? "none"}`;

  const reasonElement = document.createElement("div");
  reasonElement.className = "agent-approval-reason";
  reasonElement.textContent = `Reason: ${reason}`;

  const expiryElement = document.createElement("div");
  expiryElement.className = "agent-approval-expiry";
  expiryElement.textContent = `Expires: ${formatApprovalExpiry(expiresAtMs)}`;
  card.dataset.expiresAt = String(expiresAtMs);

  card.append(device, sourceElement, categoryElement, ruleElement, reasonElement, expiryElement);
}

export function agentDockChipText(sessions: AgentDockAttachment[]): string {
  if (sessions.length === 0) return "No session attached";
  if (sessions.length === 1) {
    const attached = sessions[0];
    return `Attached to ${attached.name} · ${attached.kind.toUpperCase()}`;
  }
  const names = sessions.slice(0, 3).map((session) => session.name).join(", ");
  const extra = sessions.length > 3 ? `, +${sessions.length - 3} more` : "";
  return `Attached to ${sessions.length} sessions: ${names}${extra}`;
}

export function agentDockIdentityLabel(identity: AgentDeviceIdentity | null): string {
  if (!identity || identity.platform === null) return "Platform: unknown";
  const platformName =
    identity.platform === "show-cli"
      ? "Show-style CLI"
      : identity.platform === "display-cli"
        ? "Display-style CLI"
        : "Shell";
  const methodText =
    identity.method === "banner"
      ? "detected by banner"
      : identity.method === "prompt"
        ? "guessed from prompt"
        : identity.method === "probe"
          ? "confirmed by probe"
          : identity.method === "override"
            ? "set manually"
            : "unknown";
  return `${platformName}${identity.version ? ` ${identity.version}` : ""} · ${methodText}`;
}

export function agentDockAutonomyBadge(policy: AgentPolicySummary | null): AgentDockBadge {
  if (!policy) return { hidden: true, text: "", auto: false };
  return {
    hidden: false,
    text: `Autonomy: ${policy.autonomy}`,
    auto: policy.autonomy === "auto",
  };
}

export function agentDockReady(status: AgentStatus | null): boolean {
  return Boolean(
    status &&
      status.policy !== null &&
      status.policyError === null &&
      status.providers.length > 0 &&
      status.active !== null,
  );
}

export function agentDockStatusNotice(status: AgentStatus | null): string {
  if (!status) return "";
  if (status.policyError) return status.policyError;
  if (!status.policy) return "Create the agent instructions file in Settings → AI Agent.";
  if (status.providers.length === 0 || status.active === null) {
    return "Add and activate a model provider in Settings → AI Agent.";
  }
  return "";
}

export function agentDockComposerState(
  ready: boolean,
  busy: boolean,
): AgentDockComposerState {
  const blocked = !ready;
  return {
    sendDisabled: blocked || busy,
    stopHidden: !busy,
    inputDisabled: blocked || busy,
  };
}

export function agentDockToolStatusLabel(status: string): string {
  switch (status.toLowerCase()) {
    case "done":
      return "Done";
    case "blocked":
      return "Blocked";
    case "failed":
      return "Failed";
    case "denied":
      return "Denied";
    case "awaiting approval":
      return "Awaiting approval";
    default:
      return status;
  }
}

export function reduceAgentDockEvent(event: AgentEvent): AgentDockEventOp {
  switch (event.type) {
    case "text":
      return { kind: "text", text: event.text };
    case "toolStart":
      return {
        kind: "toolStart",
        id: event.id,
        tool: event.tool,
        summary: event.summary,
        statusLabel: "Running…",
      };
    case "approvalRequest":
      return {
        kind: "approvalRequest",
        id: event.id,
        callId: event.callId,
        command: event.command,
        sessionId: event.sessionId,
        sessionName: event.sessionName,
        source: event.source ?? "agent",
        category: event.category ?? "",
        rule: event.rule ?? null,
        reason: event.reason ?? "",
        expiresAtMs: event.expiresAtMs ?? 0,
        choices: agentApprovalChoices(event.category ?? "", event.choices, AGENT_APPROVAL_CHOICES),
      };
    case "toolEnd":
      return {
        kind: "toolEnd",
        id: event.id,
        status: event.status,
        statusLabel: agentDockToolStatusLabel(event.status),
        output: event.output,
      };
    case "turnComplete":
      return { kind: "turnComplete", cancelled: event.cancelled };
    case "error":
      return { kind: "error", message: event.message };
  }
}

function attachmentFromThreadSession(
  session: { id: string; name: string },
  kind: string,
): AgentDockAttachment {
  return { id: session.id, name: session.name, kind };
}

export function bindAgentDock(deps: AgentDockDeps): AgentDockHandle {
  const get = <T extends HTMLElement = HTMLElement>(id: string): T => {
    const element = document.getElementById(id);
    if (!element) {
      throw new Error(`The AI agent dock is missing the #${id} element.`);
    }
    return element as T;
  };

  const toggleButton = get<HTMLButtonElement>("agent-dock-toggle");
  const panel = get("agent-dock");
  const resizer = get("agent-dock-resizer");
  const surface = document.querySelector<HTMLElement>(".terminal-surface");
  const badge = get("agent-dock-badge");
  const minimizeButton = get<HTMLButtonElement>("agent-dock-minimize");
  const chip = get("agent-dock-chip");
  const attachButton = get<HTMLButtonElement>("agent-dock-attach");
  const attachAllButton = get<HTMLButtonElement>("agent-dock-attach-all");
  const newConversationButton = get<HTMLButtonElement>("agent-dock-new");
  const sessionsPicker = get<HTMLDetailsElement>("agent-dock-sessions-picker");
  const sessionOptions = get("agent-dock-session-options");
  const attachSelectedButton = get<HTMLButtonElement>("agent-dock-attach-selected");
  const identityRow = get("agent-dock-identity-row");
  const identityLabel = get("agent-dock-identity");
  const platformSelect = get<HTMLSelectElement>("agent-dock-platform");
  const extraIdentities = get("agent-dock-extra-identities");
  const notice = get("agent-dock-notice");
  const messages = get("agent-dock-messages");
  const form = get<HTMLFormElement>("agent-dock-form");
  const input = get<HTMLTextAreaElement>("agent-dock-input");
  const sendButton = get<HTMLButtonElement>("agent-dock-send");
  const stopButton = get<HTMLButtonElement>("agent-dock-stop");

  let status: AgentStatus | null = null;
  let flashNotice: string | null = null;
  let activeThreadId: string | null = null;
  let customWidth: number | null = null;
  let drag: { pointerId: number; startX: number; startWidth: number } | null = null;
  let syncToken = 0;
  let usageSessionId: string | null | undefined = undefined;
  const threads = new Map<string, ThreadUi>();
  const pendingMcpApprovals = new Map<string, PendingMcpApproval>();
  const pickerSelected = new Set<string>();

  function notifyUsageSession(sessionId: string | null): void {
    if (usageSessionId === sessionId) return;
    usageSessionId = sessionId;
    deps.usage?.sessionChanged?.(sessionId);
  }

  function errorMessage(reason: unknown): string {
    return reason instanceof Error ? reason.message : String(reason);
  }

  function currentThread(): ThreadUi | null {
    return activeThreadId ? threads.get(activeThreadId) ?? null : null;
  }

  function renderBadge(): void {
    const info = agentDockAutonomyBadge(status?.policy ?? null);
    badge.hidden = info.hidden;
    badge.textContent = info.text;
    badge.classList.toggle("auto", info.auto);
  }

  function renderChip(): void {
    const thread = currentThread();
    chip.textContent = agentDockChipText(thread ? thread.sessions : []);
  }

  function populatePlatformOptions(select: HTMLSelectElement): void {
    const options: Array<[string, string]> = [
      ["", "Platform: auto"],
      ["show-cli", "Show-style CLI"],
      ["display-cli", "Display-style CLI"],
      ["shell", "Shell"],
    ];
    for (const [value, label] of options) {
      const option = document.createElement("option");
      option.value = value;
      option.textContent = label;
      select.append(option);
    }
  }

  function renderExtraIdentities(thread: ThreadUi | null): void {
    if (!thread || thread.sessions.length <= 1) {
      extraIdentities.hidden = true;
      extraIdentities.replaceChildren();
      return;
    }
    extraIdentities.hidden = false;
    const rows: HTMLElement[] = [];
    for (const session of thread.sessions.slice(1)) {
      const row = document.createElement("div");
      row.className = "agent-dock-identity-row agent-dock-extra-identity";

      const label = document.createElement("span");
      label.className = "agent-dock-identity";
      label.textContent = `${session.name} · ${agentDockIdentityLabel(
        thread.identities.get(session.id) ?? null,
      )}`;

      const select = document.createElement("select");
      select.className = "agent-dock-platform";
      select.setAttribute("aria-label", `Platform override for ${session.name}`);
      populatePlatformOptions(select);
      const identity = thread.identities.get(session.id) ?? null;
      select.value = identity?.platform ?? "";
      select.disabled =
        thread.identityPending.has(session.id) || thread.overridePending.has(session.id);
      select.addEventListener("change", () => {
        void changePlatformOverrideFor(thread, session.id, select.value);
      });

      row.append(label, select);
      rows.push(row);
    }
    extraIdentities.replaceChildren(...rows);
  }

  function renderIdentity(): void {
    const thread = currentThread();
    const primary = thread?.sessions[0] ?? null;
    const hasSessions = Boolean(thread && primary);
    identityRow.hidden = !hasSessions;
    if (!thread || !primary) {
      identityLabel.textContent = agentDockIdentityLabel(null);
      platformSelect.value = "";
      platformSelect.disabled = true;
    } else {
      const identity = thread.identities.get(primary.id) ?? null;
      identityLabel.textContent = agentDockIdentityLabel(identity);
      platformSelect.value = identity?.platform ?? "";
      platformSelect.disabled =
        thread.identityPending.has(primary.id) || thread.overridePending.has(primary.id);
    }
    renderExtraIdentities(thread);
  }

  function renderNotice(): void {
    const text = flashNotice ?? agentDockStatusNotice(status);
    notice.textContent = text;
    notice.hidden = text === "";
  }

  function renderComposer(): void {
    const thread = currentThread();
    const state = agentDockComposerState(agentDockReady(status), Boolean(thread?.busy));
    sendButton.disabled = state.sendDisabled;
    input.disabled = state.inputDisabled;
    stopButton.hidden = state.stopHidden;
  }

  function render(): void {
    renderBadge();
    renderChip();
    renderIdentity();
    renderNotice();
    renderComposer();
  }

  function showNotice(text: string): void {
    flashNotice = text === "" ? null : text;
    renderNotice();
  }

  function scrollToBottom(): void {
    messages.scrollTop = messages.scrollHeight;
  }

  function mcpCards(): HTMLElement[] {
    return [...pendingMcpApprovals.values()].map((pending) => pending.card);
  }

  function renderActiveThread(): void {
    const thread = currentThread();
    messages.replaceChildren(...(thread ? [...thread.nodes] : []), ...mcpCards());
    if (thread) scrollToBottom();
  }

  function addNode(thread: ThreadUi, node: HTMLElement): void {
    thread.nodes.push(node);
    if (activeThreadId === thread.threadId) {
      messages.append(node);
      scrollToBottom();
    }
  }

  function removeNode(thread: ThreadUi, node: HTMLElement): void {
    const index = thread.nodes.indexOf(node);
    if (index >= 0) thread.nodes.splice(index, 1);
    node.remove();
  }

  function appendBubble(
    thread: ThreadUi,
    kind: "user" | "assistant" | "error" | "note",
    text: string,
  ): void {
    const bubble = document.createElement("div");
    bubble.className = kind === "note" ? "agent-note" : `agent-message ${kind}`;
    if (kind === "assistant") {
      bubble.innerHTML = renderMarkdownHtml(text);
    } else {
      bubble.textContent = text;
    }
    addNode(thread, bubble);
  }

  function clearThreadConversation(thread: ThreadUi): void {
    thread.pendingApprovals.clear();
    thread.toolCards.clear();
    thread.nodes = [];
    if (activeThreadId === thread.threadId) renderActiveThread();
  }

  function appendToolCard(
    thread: ThreadUi,
    id: string,
    tool: string,
    summary: string,
    statusLabel: string,
  ): void {
    const card = document.createElement("div");
    card.className = "agent-tool-card";
    card.dataset.toolId = id;

    const header = document.createElement("div");
    header.className = "agent-tool-header";

    const name = document.createElement("span");
    name.className = "agent-tool-name";
    name.textContent = tool;

    const summaryCode = document.createElement("code");
    summaryCode.className = "agent-tool-summary";
    summaryCode.textContent = summary;

    const state = document.createElement("span");
    state.className = "agent-tool-state";
    state.textContent = statusLabel;

    header.append(name, summaryCode, state);
    card.append(header);
    thread.toolCards.set(id, { card, state });
    addNode(thread, card);
  }

  function finishToolCard(
    thread: ThreadUi,
    id: string,
    statusLabel: string,
    output: string | null,
  ): void {
    const entry = thread.toolCards.get(id);
    if (!entry) return;
    entry.state.textContent = statusLabel;
    if (output) {
      const details = document.createElement("details");
      details.className = "agent-tool-output";
      const summary = document.createElement("summary");
      summary.textContent = "Output";
      const pre = document.createElement("pre");
      pre.textContent = output;
      details.append(summary, pre);
      entry.card.append(details);
    }
    if (activeThreadId === thread.threadId) scrollToBottom();
  }

  function removePendingApproval(thread: ThreadUi, requestId: string): void {
    const pending = thread.pendingApprovals.get(requestId);
    if (!pending) return;
    thread.pendingApprovals.delete(requestId);
    removeNode(thread, pending.card);
  }

  function removePendingApprovalsForCall(thread: ThreadUi, callId: string): void {
    for (const [requestId, pending] of [...thread.pendingApprovals]) {
      if (pending.callId === callId) removePendingApproval(thread, requestId);
    }
  }

  function clearPendingApprovals(thread: ThreadUi): void {
    for (const requestId of [...thread.pendingApprovals.keys()]) {
      removePendingApproval(thread, requestId);
    }
  }

  async function decideApproval(
    thread: ThreadUi,
    pending: PendingApproval,
    decision: ApprovalDecision,
  ): Promise<void> {
    if (thread.pendingApprovals.get(pending.requestId) !== pending) return;
    if (pending.buttons.every((button) => button.disabled)) return;
    for (const button of pending.buttons) button.disabled = true;
    try {
      await deps.approve(pending.requestId, decision);
    } catch (reason) {
      if (thread.pendingApprovals.get(pending.requestId) !== pending) return;
      if (thread.sessions.some((session) => session.id === pending.sessionId)) {
        for (const button of pending.buttons) button.disabled = false;
      }
      showNotice(errorMessage(reason));
      return;
    }
    if (thread.pendingApprovals.get(pending.requestId) !== pending) return;
    const tool = thread.toolCards.get(pending.callId);
    if (tool) tool.state.textContent = decision === "deny" ? "Denied" : "Approved…";
    if (activeThreadId === thread.threadId) scrollToBottom();
  }

  function appendApprovalCard(
    thread: ThreadUi,
    id: string,
    callId: string,
    command: string,
    sessionId: string,
    sessionName: string,
    source: "agent" | "mcp",
    category: string,
    rule: string | null,
    reason: string,
    expiresAtMs: number,
    choices: ApprovalDecision[],
  ): void {
    const card = document.createElement("div");
    card.className = "agent-approval-card";
    card.dataset.approvalId = id;

    const title = document.createElement("div");
    title.className = "agent-approval-title";
    title.textContent = "Approval required";

    const commandElement = document.createElement("pre");
    commandElement.className = "agent-approval-command";
    commandElement.textContent = command;

    const resolvedName =
      sessionName ||
      thread.sessions.find((session) => session.id === sessionId)?.name ||
      "unknown";

    const actions = document.createElement("div");
    actions.className = "agent-approval-actions";

    const pending: PendingApproval = {
      requestId: id,
      callId,
      sessionId,
      sessionName: resolvedName,
      card,
      buttons: [],
    };
    const addButton = (choice: ApprovalDecision): void => {
      const label = APPROVAL_DECISION_LABELS[choice] ?? String(choice);
      const className =
        choice === "once" || choice === "runOnce"
          ? "primary"
          : choice === "deny"
            ? "danger"
            : "secondary";
      const button = document.createElement("button");
      button.type = "button";
      button.className = `button small ${className}`;
      button.textContent = label;
      button.dataset.decision = String(choice);
      button.addEventListener("click", () => {
        void decideApproval(thread, pending, choice);
      });
      pending.buttons.push(button as HTMLButtonElement);
      actions.append(button);
    };
    const offered = agentApprovalChoices(category, choices, AGENT_APPROVAL_CHOICES);
    for (const choice of offered) addButton(choice);

    card.append(title, commandElement);
    appendApprovalMetadata(
      card,
      source,
      resolvedName,
      category,
      rule,
      reason,
      expiresAtMs,
    );
    card.append(actions);
    thread.pendingApprovals.set(id, pending);
    addNode(thread, card);
  }

  function removeMcpApproval(id: string): void {
    const pending = pendingMcpApprovals.get(id);
    if (!pending) return;
    pendingMcpApprovals.delete(id);
    pending.card.remove();
  }

  async function decideMcpApproval(
    pending: PendingMcpApproval,
    decision: ApprovalDecision,
  ): Promise<void> {
    if (pendingMcpApprovals.get(pending.info.id) !== pending) return;
    if (pending.buttons.every((button) => button.disabled)) return;
    for (const button of pending.buttons) button.disabled = true;
    try {
      await deps.approveMcp(pending.info.id, decision);
    } catch (reason) {
      if (pendingMcpApprovals.get(pending.info.id) !== pending) return;
      for (const button of pending.buttons) button.disabled = false;
      showNotice(errorMessage(reason));
      return;
    }
    if (pendingMcpApprovals.get(pending.info.id) !== pending) return;
    pending.state.hidden = false;
    pending.state.textContent = decision === "deny" ? "Denied" : "Approved…";
    scrollToBottom();
  }

  function appendMcpApprovalCard(info: McpPendingApproval): void {
    if (pendingMcpApprovals.has(info.id)) return;
    const card = document.createElement("div");
    card.className = "agent-approval-card";
    card.dataset.approvalId = info.id;

    const title = document.createElement("div");
    title.className = "agent-approval-title";
    title.textContent = "Approval required (MCP client)";

    const commandElement = document.createElement("pre");
    commandElement.className = "agent-approval-command";
    commandElement.textContent = info.command;

    const state = document.createElement("div");
    state.className = "agent-approval-state";
    state.hidden = true;

    const actions = document.createElement("div");
    actions.className = "agent-approval-actions";

    const pending: PendingMcpApproval = { info, card, buttons: [], state };
    const addButton = (choice: ApprovalDecision): void => {
      const label = APPROVAL_DECISION_LABELS[choice] ?? String(choice);
      const className =
        choice === "once" || choice === "runOnce"
          ? "primary"
          : choice === "deny"
            ? "danger"
            : "secondary";
      const button = document.createElement("button");
      button.type = "button";
      button.className = `button small ${className}`;
      button.textContent = label;
      button.dataset.decision = String(choice);
      button.addEventListener("click", () => {
        void decideMcpApproval(pending, choice);
      });
      pending.buttons.push(button as HTMLButtonElement);
      actions.append(button);
    };
    const offered = agentApprovalChoices(info.category ?? "", info.choices, MCP_APPROVAL_CHOICES);
    for (const choice of offered) addButton(choice);

    card.append(title, commandElement);
    appendApprovalMetadata(
      card,
      info.source ?? "mcp",
      info.sessionName,
      info.category ?? "",
      info.rule ?? null,
      info.reason ?? "",
      info.expiresAtMs ?? 0,
    );
    card.append(state, actions);
    pendingMcpApprovals.set(info.id, pending);
    messages.append(card);
    scrollToBottom();
  }

  async function refreshMcpPending(): Promise<void> {
    let pending: McpPendingApproval[];
    try {
      pending = await deps.mcpPendingApprovals();
    } catch {
      return;
    }
    for (const info of pending) {
      if (pendingMcpApprovals.has(info.id)) continue;
      appendMcpApprovalCard(info);
    }
  }

  function handleEvent(thread: ThreadUi, event: AgentEvent): void {
    const op = reduceAgentDockEvent(event);
    switch (op.kind) {
      case "text":
        appendBubble(thread, "assistant", op.text);
        break;
      case "toolStart":
        appendToolCard(thread, op.id, op.tool, op.summary, op.statusLabel);
        break;
      case "approvalRequest": {
        const tool = thread.toolCards.get(op.callId);
        if (tool) tool.state.textContent = agentDockToolStatusLabel("awaiting approval");
        appendApprovalCard(
          thread,
          op.id,
          op.callId,
          op.command,
          op.sessionId,
          op.sessionName,
          op.source,
          op.category,
          op.rule,
          op.reason,
          op.expiresAtMs,
          op.choices,
        );
        break;
      }
      case "toolEnd":
        removePendingApprovalsForCall(thread, op.id);
        finishToolCard(thread, op.id, op.statusLabel, op.output);
        break;
      case "turnComplete":
        clearPendingApprovals(thread);
        thread.busy = false;
        if (activeThreadId === thread.threadId) renderComposer();
        if (op.cancelled) appendBubble(thread, "note", "Stopped.");
        void refreshThreadIdentities(thread);
        deps.usage?.turnEnded?.();
        break;
      case "error":
        appendBubble(thread, "error", op.message);
        break;
    }
  }

  function upsertThread(
    view: AgentThreadView,
    knownKinds: Map<string, string> = new Map(),
  ): ThreadUi {
    const existing = threads.get(view.threadId);
    const sessions = view.sessions.map((session) => {
      const kind =
        existing?.sessions.find((candidate) => candidate.id === session.id)?.kind ??
        knownKinds.get(session.id) ??
        "ssh";
      return attachmentFromThreadSession(session, kind);
    });
    if (!existing) {
      const thread: ThreadUi = {
        threadId: view.threadId,
        sessions,
        nodes: [],
        toolCards: new Map(),
        pendingApprovals: new Map(),
        identities: new Map(),
        identityPending: new Set(),
        overridePending: new Set(),
        busy: false,
        epoch: 0,
      };
      threads.set(thread.threadId, thread);
      return thread;
    }
    const ids = new Set(sessions.map((session) => session.id));
    for (const key of [...existing.identities.keys()]) {
      if (!ids.has(key)) existing.identities.delete(key);
    }
    for (const key of [...existing.identityPending]) {
      if (!ids.has(key)) existing.identityPending.delete(key);
    }
    for (const key of [...existing.overridePending]) {
      if (!ids.has(key)) existing.overridePending.delete(key);
    }
    existing.sessions = sessions.length > 0 ? sessions : existing.sessions;
    return existing;
  }

  function activateThread(threadId: string): void {
    const thread = threads.get(threadId);
    if (!thread) return;
    flashNotice = null;
    activeThreadId = threadId;
    renderActiveThread();
    render();
    void refreshThreadIdentities(thread);
  }

  function renderPicker(): void {
    const open = deps.openSessions();
    const openIds = new Set(open.map((session) => session.id));
    for (const id of [...pickerSelected]) {
      if (!openIds.has(id)) pickerSelected.delete(id);
    }
    if (open.length === 0) {
      const empty = document.createElement("span");
      empty.className = "agent-dock-picker-empty";
      empty.textContent = "No open SSH sessions.";
      sessionOptions.replaceChildren(empty);
      return;
    }
    const rows: HTMLElement[] = [];
    for (const session of open) {
      const label = document.createElement("label");
      label.className = "agent-dock-session-option";

      const checkbox = document.createElement("input");
      checkbox.type = "checkbox";
      checkbox.value = session.id;
      checkbox.checked = pickerSelected.has(session.id);
      checkbox.addEventListener("change", () => {
        if (checkbox.checked) pickerSelected.add(session.id);
        else pickerSelected.delete(session.id);
      });

      const name = document.createElement("span");
      name.className = "agent-dock-session-name";
      name.textContent = session.name;

      label.append(checkbox, name);
      rows.push(label);
    }
    sessionOptions.replaceChildren(...rows);
  }

  async function syncActiveTab(): Promise<void> {
    const token = ++syncToken;
    const session = deps.activeSession();
    if (!session) {
      const changed = activeThreadId !== null;
      activeThreadId = null;
      if (changed) renderActiveThread();
      render();
      notifyUsageSession(null);
      return;
    }
    let view: AgentThreadView | null;
    try {
      view = await deps.threadForSession(session.id);
    } catch {
      return;
    }
    if (token !== syncToken) return;
    if (!view) {
      const changed = activeThreadId !== null;
      activeThreadId = null;
      if (changed) renderActiveThread();
      render();
      notifyUsageSession(session.id);
      return;
    }
    const thread = upsertThread(view, new Map([[session.id, session.kind]]));
    notifyUsageSession(session.id);
    if (activeThreadId === thread.threadId) {
      render();
      void refreshThreadIdentities(thread);
    } else {
      activateThread(thread.threadId);
    }
    if (!panel.hidden && !input.disabled) input.focus();
  }

  async function attachFlow(attachments: AgentDockAttachment[]): Promise<void> {
    if (attachments.length === 0) return;
    const current = currentThread();
    if (current?.busy) {
      try {
        await deps.cancel(current.threadId);
      } catch {
        // A cancelled turn that already ended is fine to ignore here.
      }
    }
    let view: AgentThreadView;
    try {
      view = await deps.attachSessions(attachments);
    } catch (reason) {
      showNotice(errorMessage(reason));
      return;
    }
    const known = new Map(attachments.map((session) => [session.id, session.kind]));
    const thread = upsertThread(view, known);
    activateThread(thread.threadId);
    if (thread.sessions.length === 1) {
      showNotice(`Attached to ${thread.sessions[0].name}.`);
    } else {
      showNotice(
        `Attached to ${thread.sessions.length} sessions: ${thread.sessions
          .map((session) => session.name)
          .join(", ")}.`,
      );
    }
    if (!input.disabled) input.focus();
  }

  async function attachToActiveTab(): Promise<void> {
    const session = deps.activeSession();
    if (!session) {
      showNotice("Open an SSH session in the active tab to attach the agent.");
      return;
    }
    const thread = currentThread();
    if (thread && thread.sessions.some((attached) => attached.id === session.id)) {
      showNotice("Already attached to this session.");
      return;
    }
    await attachFlow([session]);
  }

  async function attachAllActiveSessions(): Promise<void> {
    const all = deps.openSessions();
    if (all.length === 0) {
      showNotice("No active SSH sessions to attach.");
      return;
    }
    await attachFlow(all);
  }

  async function attachSelectedSessions(): Promise<void> {
    const ids: string[] = [];
    for (const row of Array.from(sessionOptions.children)) {
      const checkbox = row.children[0] as HTMLInputElement | undefined;
      if (checkbox && checkbox.checked && checkbox.value) ids.push(checkbox.value);
    }
    if (ids.length === 0) {
      showNotice("Select at least one session.");
      return;
    }
    const chosen = deps.openSessions().filter((session) => ids.includes(session.id));
    if (chosen.length === 0) {
      showNotice("Select at least one session.");
      return;
    }
    await attachFlow(chosen);
  }

  async function send(): Promise<void> {
    const message = input.value.trim();
    if (!message || !agentDockReady(status)) return;
    let thread = currentThread();
    if (thread?.busy) return;

    if (!thread) {
      const session = deps.activeSession();
      if (!session) {
        showNotice("Open an SSH session in the active tab to attach the agent.");
        return;
      }
      let view: AgentThreadView;
      try {
        view = await deps.attachSessions([session]);
      } catch (reason) {
        showNotice(errorMessage(reason));
        return;
      }
      thread = upsertThread(view, new Map([[session.id, session.kind]]));
      activateThread(thread.threadId);
    }

    if (thread.busy) return;
    flashNotice = null;
    renderNotice();
    appendBubble(thread, "user", message);
    input.value = "";
    thread.busy = true;
    if (activeThreadId === thread.threadId) renderComposer();
    deps.usage?.turnStarted?.();

    const threadId = thread.threadId;
    const turnEpoch = thread.epoch;
    let turnEnded = false;
    const onEvent = (event: AgentEvent) => {
      if (threads.get(threadId) !== thread) return;
      if (thread.epoch !== turnEpoch) return;
      if (event.type === "turnComplete") turnEnded = true;
      handleEvent(thread, event);
    };

    try {
      await deps.chat(threadId, message, onEvent);
    } catch (reason) {
      if (threads.get(threadId) === thread && thread.epoch === turnEpoch) {
        showNotice(errorMessage(reason));
      }
    } finally {
      if (threads.get(threadId) === thread && thread.epoch === turnEpoch && !turnEnded) {
        thread.busy = false;
        if (activeThreadId === thread.threadId) renderComposer();
        deps.usage?.turnEnded?.();
      }
    }
  }

  async function newConversation(): Promise<void> {
    const thread = currentThread();
    if (!thread) return;
    if (thread.busy) {
      try {
        await deps.cancel(thread.threadId);
      } catch {
        // Ignore a turn that already finished.
      }
    }
    try {
      await deps.newConversation(thread.threadId);
    } catch (reason) {
      showNotice(errorMessage(reason));
      return;
    }
    if (threads.get(thread.threadId) !== thread) return;
    thread.epoch += 1;
    thread.busy = false;
    clearThreadConversation(thread);
    if (activeThreadId === thread.threadId) {
      renderActiveThread();
      renderComposer();
    }
    deps.usage?.turnEnded?.();
    showNotice("New conversation.");
    if (!input.disabled) input.focus();
  }

  async function refreshIdentityFor(thread: ThreadUi, sessionId: string): Promise<void> {
    if (!thread.sessions.some((session) => session.id === sessionId)) return;
    thread.identityPending.add(sessionId);
    if (activeThreadId === thread.threadId) renderIdentity();
    let next: AgentDeviceIdentity;
    try {
      next = await deps.deviceIdentity(sessionId);
    } catch {
      if (threads.get(thread.threadId) === thread) {
        thread.identityPending.delete(sessionId);
        if (activeThreadId === thread.threadId) renderIdentity();
      }
      return;
    }
    if (threads.get(thread.threadId) !== thread) return;
    if (!thread.sessions.some((session) => session.id === sessionId)) {
      thread.identityPending.delete(sessionId);
      return;
    }
    thread.identities.set(sessionId, next);
    thread.identityPending.delete(sessionId);
    if (activeThreadId === thread.threadId) renderIdentity();
  }

  function refreshThreadIdentities(thread: ThreadUi): void {
    for (const session of [...thread.sessions]) {
      void refreshIdentityFor(thread, session.id);
    }
  }

  async function changePlatformOverrideFor(
    thread: ThreadUi,
    sessionId: string,
    selected: string,
  ): Promise<void> {
    if (threads.get(thread.threadId) !== thread) return;
    if (!thread.sessions.some((session) => session.id === sessionId)) return;
    if (thread.overridePending.has(sessionId)) return;
    const platform: string | null = selected === "" ? null : selected;
    thread.overridePending.add(sessionId);
    if (activeThreadId === thread.threadId) renderIdentity();
    try {
      const identity = await deps.setPlatformOverride(sessionId, platform);
      if (threads.get(thread.threadId) !== thread) return;
      if (!thread.sessions.some((session) => session.id === sessionId)) return;
      thread.overridePending.delete(sessionId);
      thread.identities.set(sessionId, identity);
      if (activeThreadId === thread.threadId) renderIdentity();
    } catch (reason) {
      if (threads.get(thread.threadId) !== thread) return;
      thread.overridePending.delete(sessionId);
      if (activeThreadId === thread.threadId) renderIdentity();
      showNotice(errorMessage(reason));
    }
  }

  function applyWidth(): void {
    if (surface) {
      if (customWidth === null) surface.style.removeProperty("--agent-dock-width");
      else surface.style.setProperty("--agent-dock-width", `${clampAgentDockWidth(customWidth, window.innerWidth)}px`);
    }
    if (!panel.hidden) {
      const width = customWidth ?? Math.round(panel.getBoundingClientRect().width);
      if (width > 0) resizer.setAttribute("aria-valuenow", String(width));
    } else {
      resizer.removeAttribute("aria-valuenow");
    }
  }

  function applyOpen(): void {
    const open = !panel.hidden;
    toggleButton.setAttribute("aria-pressed", String(open));
    surface?.classList.toggle("agent-dock-open", open);
    applyWidth();
  }

  function open(): void {
    panel.hidden = false;
    applyOpen();
    deps.usage?.opened?.();
    const pending = refreshStatus();
    void refreshMcpPending();
    renderPicker();
    void syncActiveTab();
    if (!input.disabled) input.focus();
    void pending.then(() => {
      if (!panel.hidden && !input.disabled) input.focus();
    });
  }

  function close(): void {
    panel.hidden = true;
    applyOpen();
    deps.usage?.closed?.();
  }

  resizer.addEventListener("pointerdown", (event) => {
    const pointer = event as PointerEvent;
    if (pointer.button !== 0 || panel.hidden) return;
    drag = {
      pointerId: pointer.pointerId,
      startX: pointer.clientX,
      startWidth: panel.getBoundingClientRect().width,
    };
    try {
      resizer.setPointerCapture(pointer.pointerId);
    } catch {
      // Pointer capture is best effort; dragging still tracks outside the handle.
    }
    surface?.classList.add("agent-dock-resizing");
    pointer.preventDefault();
  });
  resizer.addEventListener("pointermove", (event) => {
    const pointer = event as PointerEvent;
    if (!drag || pointer.pointerId !== drag.pointerId) return;
    customWidth = clampAgentDockWidth(
      drag.startWidth + drag.startX - pointer.clientX,
      window.innerWidth,
    );
    applyWidth();
  });
  function endDrag(event: PointerEvent): void {
    if (!drag || event.pointerId !== drag.pointerId) return;
    drag = null;
    try {
      resizer.releasePointerCapture(event.pointerId);
    } catch {
      // The capture may already be gone when the pointer is cancelled.
    }
    surface?.classList.remove("agent-dock-resizing");
  }
  resizer.addEventListener("pointerup", endDrag);
  resizer.addEventListener("pointercancel", endDrag);
  resizer.addEventListener("dblclick", () => {
    customWidth = null;
    applyWidth();
  });
  resizer.addEventListener("keydown", (event) => {
    const key = event as KeyboardEvent;
    const current = customWidth ?? Math.round(panel.getBoundingClientRect().width);
    const step = key.shiftKey ? 48 : 16;
    let width = current;
    if (key.key === "ArrowLeft") width = current + step;
    else if (key.key === "ArrowRight") width = current - step;
    else if (key.key === "Home") width = AGENT_DOCK_MIN_WIDTH;
    else if (key.key === "End") width = AGENT_DOCK_MAX_WIDTH;
    else if (key.key === "Enter") {
      key.preventDefault();
      customWidth = null;
      applyWidth();
      return;
    } else {
      return;
    }
    key.preventDefault();
    customWidth = clampAgentDockWidth(width, window.innerWidth);
    applyWidth();
  });
  window.addEventListener("resize", () => {
    if (customWidth === null) return;
    const next = clampAgentDockWidth(customWidth, window.innerWidth);
    if (next !== customWidth) {
      customWidth = next;
      applyWidth();
    }
  });

  function toggle(): void {
    if (panel.hidden) open();
    else close();
  }

  async function refreshStatus(): Promise<void> {
    try {
      status = await deps.status();
      flashNotice = null;
    } catch (reason) {
      flashNotice = errorMessage(reason);
    }
    render();
    if (status) deps.usage?.statusChanged?.(status.active);
  }

  function tabChanged(): void {
    void syncActiveTab();
  }

  function sessionEnded(sessionId: string): void {
    try {
      void deps.sessionEnded(sessionId).catch(() => undefined);
    } catch {
      // Backend notification is best-effort.
    }
    for (const thread of [...threads.values()]) {
      const ended = thread.sessions.find((session) => session.id === sessionId);
      if (!ended) continue;
      thread.sessions = thread.sessions.filter((session) => session.id !== sessionId);
      thread.identities.delete(sessionId);
      thread.identityPending.delete(sessionId);
      thread.overridePending.delete(sessionId);
      for (const pending of thread.pendingApprovals.values()) {
        if (pending.sessionId !== sessionId) continue;
        for (const button of pending.buttons) button.disabled = true;
      }
      if (thread.sessions.length === 0) {
        thread.epoch += 1;
        thread.busy = false;
        threads.delete(thread.threadId);
        if (activeThreadId === thread.threadId) {
          activeThreadId = null;
          renderActiveThread();
          render();
          showNotice(SESSION_ENDED_NOTICE);
        }
        continue;
      }
      if (activeThreadId === thread.threadId) {
        renderChip();
        renderIdentity();
        renderComposer();
        showNotice(
          `${ended.name} ended. Still attached to ${thread.sessions
            .map((session) => session.name)
            .join(", ")}.`,
        );
        void refreshThreadIdentities(thread);
      }
    }
  }

  function resolveAgentLink(target: unknown): HTMLAnchorElement | null {
    if (!target || typeof target !== "object") return null;
    const element = target as {
      closest?: (selector: string) => Element | null;
      getAttribute?: (name: string) => string | null;
      dataset?: Record<string, string>;
      parentElement?: unknown;
      parent?: unknown;
    };
    if (typeof element.closest === "function") {
      const closest = element.closest("a[data-agent-link]");
      if (closest) return closest as HTMLAnchorElement;
    }
    let current: unknown = element;
    while (current && typeof current === "object") {
      const node = current as typeof element;
      if (
        typeof node.getAttribute === "function" &&
        node.getAttribute("href") !== null &&
        (node.dataset?.agentLink !== undefined ||
          node.getAttribute("data-agent-link") !== null)
      ) {
        return node as unknown as HTMLAnchorElement;
      }
      current = node.parentElement ?? node.parent;
    }
    return null;
  }

  toggleButton.addEventListener("click", () => toggle());
  minimizeButton.addEventListener("click", () => close());

  attachButton.addEventListener("click", () => {
    void attachToActiveTab();
  });

  attachAllButton.addEventListener("click", () => {
    void attachAllActiveSessions();
  });

  newConversationButton.addEventListener("click", () => {
    void newConversation();
  });

  attachSelectedButton.addEventListener("click", () => {
    void attachSelectedSessions();
  });

  sessionsPicker.addEventListener("toggle", () => {
    renderPicker();
  });

  platformSelect.addEventListener("change", () => {
    const thread = currentThread();
    const primary = thread?.sessions[0];
    if (!thread || !primary) return;
    void changePlatformOverrideFor(thread, primary.id, platformSelect.value);
  });

  messages.addEventListener("click", (event) => {
    const evt = event as { target?: unknown; preventDefault?: () => void };
    const link = resolveAgentLink(evt.target);
    if (!link) return;
    const href = link.getAttribute("href") ?? "";
    if (!href) return;
    evt.preventDefault?.();
    void deps.openExternalUrl(href).catch((reason) => showNotice(errorMessage(reason)));
  });

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    void send();
  });

  sendButton.addEventListener("click", (event) => {
    if (event && typeof event.preventDefault === "function") event.preventDefault();
    void send();
  });

  input.addEventListener("keydown", (event) => {
    const key = (event as KeyboardEvent).key;
    if (key === "Enter" && ((event as KeyboardEvent).ctrlKey || (event as KeyboardEvent).metaKey)) {
      event.preventDefault();
      void send();
    }
  });

  stopButton.addEventListener("click", async () => {
    const thread = currentThread();
    if (!thread || !thread.busy) return;
    try {
      await deps.cancel(thread.threadId);
    } catch (reason) {
      showNotice(errorMessage(reason));
    }
  });

  function mcpApprovalRequested(info: McpPendingApproval): void {
    appendMcpApprovalCard(info);
  }

  function mcpApprovalResolved(id: string): void {
    removeMcpApproval(id);
  }

  renderPicker();
  render();
  applyOpen();

  return {
    open,
    close,
    toggle,
    refreshStatus,
    tabChanged,
    sessionEnded,
    mcpApprovalRequested,
    mcpApprovalResolved,
  };
}
