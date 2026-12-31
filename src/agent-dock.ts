import type {
  AgentDeviceIdentity,
  AgentEvent,
  AgentPolicySummary,
  AgentStatus,
  ApprovalDecision,
  McpPendingApproval,
} from "./desktop";
import { renderMarkdownHtml } from "./markdown";

export interface AgentDockAttachment {
  id: string;
  name: string;
  kind: string;
}

export interface AgentDockDeps {
  chat(sessionId: string, message: string, onEvent: (event: AgentEvent) => void): Promise<void>;
  cancel(sessionId: string): Promise<void>;
  newConversation(sessionId: string): Promise<void>;
  approve(requestId: string, decision: ApprovalDecision): Promise<void>;
  status(): Promise<AgentStatus>;
  deviceIdentity(sessionId: string): Promise<AgentDeviceIdentity>;
  setPlatformOverride(sessionId: string, platform: string | null): Promise<AgentDeviceIdentity>;
  activeSession(): AgentDockAttachment | null;
  mcpPendingApprovals(): Promise<McpPendingApproval[]>;
  approveMcp(requestId: string, decision: ApprovalDecision): Promise<void>;
  openExternalUrl(url: string): Promise<void>;
}

export interface AgentDockHandle {
  open(): void;
  close(): void;
  toggle(): void;
  refreshStatus(): Promise<void>;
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
  | { kind: "approvalRequest"; id: string; callId: string; command: string }
  | { kind: "toolEnd"; id: string; status: string; statusLabel: string; output: string | null }
  | { kind: "turnComplete"; cancelled: boolean }
  | { kind: "error"; message: string };

interface PendingApproval {
  requestId: string;
  callId: string;
  card: HTMLElement;
  buttons: HTMLButtonElement[];
}

interface PendingMcpApproval {
  info: McpPendingApproval;
  card: HTMLElement;
  buttons: HTMLButtonElement[];
  state: HTMLElement;
}

export function agentDockChipText(
  attached: AgentDockAttachment | null,
  attachedEnded: boolean,
): string {
  if (!attached) return "No session attached";
  if (attachedEnded) return `${attached.name} · session ended`;
  return `Attached to ${attached.name} · ${attached.kind.toUpperCase()}`;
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

export function agentDockStatusNotice(
  status: AgentStatus | null,
  attached: AgentDockAttachment | null,
  attachedEnded: boolean,
): string {
  if (!status) return "";
  if (status.policyError) return status.policyError;
  if (!status.policy) return "Create the agent instructions file in Settings → AI Agent.";
  if (status.providers.length === 0 || status.active === null) {
    return "Add and activate a model provider in Settings → AI Agent.";
  }
  if (attached && attachedEnded) {
    return "The attached session ended. Attach to an active SSH tab to continue.";
  }
  return "";
}

export function agentDockComposerState(
  ready: boolean,
  busy: boolean,
  attachedEnded: boolean,
): AgentDockComposerState {
  const blocked = !ready || attachedEnded;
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
  const badge = get("agent-dock-badge");
  const minimizeButton = get<HTMLButtonElement>("agent-dock-minimize");
  const chip = get("agent-dock-chip");
  const attachButton = get<HTMLButtonElement>("agent-dock-attach");
  const identityLabel = get("agent-dock-identity");
  const platformSelect = get<HTMLSelectElement>("agent-dock-platform");
  const notice = get("agent-dock-notice");
  const messages = get("agent-dock-messages");
  const form = get<HTMLFormElement>("agent-dock-form");
  const input = get<HTMLTextAreaElement>("agent-dock-input");
  const sendButton = get<HTMLButtonElement>("agent-dock-send");
  const stopButton = get<HTMLButtonElement>("agent-dock-stop");

  let status: AgentStatus | null = null;
  let attached: AgentDockAttachment | null = null;
  let attachedEnded = false;
  let busy = false;
  let epoch = 0;
  let flashNotice: string | null = null;
  let identity: AgentDeviceIdentity | null = null;
  let overridePending = false;
  const toolCards = new Map<string, { card: HTMLElement; state: HTMLElement }>();
  const pendingApprovals = new Map<string, PendingApproval>();
  const pendingMcpApprovals = new Map<string, PendingMcpApproval>();

  function errorMessage(reason: unknown): string {
    return reason instanceof Error ? reason.message : String(reason);
  }

  function renderBadge(): void {
    const info = agentDockAutonomyBadge(status?.policy ?? null);
    badge.hidden = info.hidden;
    badge.textContent = info.text;
    badge.classList.toggle("auto", info.auto);
  }

  function renderChip(): void {
    chip.textContent = agentDockChipText(attached, attachedEnded);
  }

  function renderIdentity(): void {
    identityLabel.textContent = agentDockIdentityLabel(identity);
    platformSelect.value = identity?.platform ?? "";
    platformSelect.disabled = !attached || attachedEnded || overridePending;
  }

  function renderNotice(): void {
    const text = flashNotice ?? agentDockStatusNotice(status, attached, attachedEnded);
    notice.textContent = text;
    notice.hidden = text === "";
  }

  function renderComposer(): void {
    const state = agentDockComposerState(agentDockReady(status), busy, attachedEnded);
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

  function wireExternalLinks(container: HTMLElement): void {
    if (typeof container.querySelectorAll !== "function") return;
    const links = container.querySelectorAll<HTMLAnchorElement>("a[data-agent-link]");
    for (const link of Array.from(links)) {
      link.addEventListener("click", (event) => {
        event.preventDefault();
        const href = link.getAttribute("href") ?? "";
        if (!href) return;
        void deps.openExternalUrl(href).catch((reason) => showNotice(errorMessage(reason)));
      });
    }
  }

  function appendBubble(kind: "user" | "assistant" | "error" | "note", text: string): void {
    const bubble = document.createElement("div");
    bubble.className = kind === "note" ? "agent-note" : `agent-message ${kind}`;
    if (kind === "assistant") {
      bubble.innerHTML = renderMarkdownHtml(text);
      wireExternalLinks(bubble);
    } else {
      bubble.textContent = text;
    }
    messages.append(bubble);
    scrollToBottom();
  }

  function clearConversation(): void {
    pendingApprovals.clear();
    toolCards.clear();
    // MCP approvals belong to external clients, not the conversation turn, so
    // their cards survive a clear and are re-attached after the log empties.
    const mcpCards = [...pendingMcpApprovals.values()].map((pending) => pending.card);
    messages.replaceChildren(...mcpCards);
  }

  function appendToolCard(id: string, tool: string, summary: string, statusLabel: string): void {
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
    messages.append(card);
    toolCards.set(id, { card, state });
    scrollToBottom();
  }

  function finishToolCard(id: string, statusLabel: string, output: string | null): void {
    const entry = toolCards.get(id);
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
    scrollToBottom();
  }

  function removePendingApproval(requestId: string): void {
    const pending = pendingApprovals.get(requestId);
    if (!pending) return;
    pendingApprovals.delete(requestId);
    pending.card.remove();
  }

  function removePendingApprovalsForCall(callId: string): void {
    for (const [requestId, pending] of [...pendingApprovals]) {
      if (pending.callId === callId) removePendingApproval(requestId);
    }
  }

  function clearPendingApprovals(): void {
    for (const requestId of [...pendingApprovals.keys()]) removePendingApproval(requestId);
  }

  async function decideApproval(
    pending: PendingApproval,
    decision: ApprovalDecision,
  ): Promise<void> {
    if (pendingApprovals.get(pending.requestId) !== pending) return;
    if (pending.buttons.every((button) => button.disabled)) return;
    for (const button of pending.buttons) button.disabled = true;
    try {
      await deps.approve(pending.requestId, decision);
    } catch (reason) {
      if (pendingApprovals.get(pending.requestId) !== pending) return;
      if (!attachedEnded) {
        for (const button of pending.buttons) button.disabled = false;
      }
      showNotice(errorMessage(reason));
      return;
    }
    if (pendingApprovals.get(pending.requestId) !== pending) return;
    const tool = toolCards.get(pending.callId);
    if (tool) tool.state.textContent = decision === "deny" ? "Denied" : "Approved…";
    scrollToBottom();
  }

  function appendApprovalCard(id: string, callId: string, command: string): void {
    const card = document.createElement("div");
    card.className = "agent-approval-card";
    card.dataset.approvalId = id;

    const title = document.createElement("div");
    title.className = "agent-approval-title";
    title.textContent = "Approval required";

    const commandElement = document.createElement("pre");
    commandElement.className = "agent-approval-command";
    commandElement.textContent = command;

    const device = document.createElement("div");
    device.className = "agent-approval-device";
    device.textContent = `Session: ${attached?.name ?? "unknown"}`;

    const actions = document.createElement("div");
    actions.className = "agent-approval-actions";

    const pending: PendingApproval = { requestId: id, callId, card, buttons: [] };
    const addButton = (label: string, className: string, decision: ApprovalDecision): void => {
      const button = document.createElement("button");
      button.type = "button";
      button.className = `button small ${className}`;
      button.textContent = label;
      button.addEventListener("click", () => {
        void decideApproval(pending, decision);
      });
      pending.buttons.push(button as HTMLButtonElement);
      actions.append(button);
    };
    addButton("Run once", "primary", "runOnce");
    addButton("Allow for this run", "secondary", "allowForRun");
    addButton("Deny", "danger", "deny");

    card.append(title, commandElement, device, actions);
    pendingApprovals.set(id, pending);
    messages.append(card);
    scrollToBottom();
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

    const device = document.createElement("div");
    device.className = "agent-approval-device";
    device.textContent = `Session: ${info.sessionName}`;

    const state = document.createElement("div");
    state.className = "agent-approval-state";
    state.hidden = true;

    const actions = document.createElement("div");
    actions.className = "agent-approval-actions";

    const pending: PendingMcpApproval = { info, card, buttons: [], state };
    const addButton = (label: string, className: string, decision: ApprovalDecision): void => {
      const button = document.createElement("button");
      button.type = "button";
      button.className = `button small ${className}`;
      button.textContent = label;
      button.addEventListener("click", () => {
        void decideMcpApproval(pending, decision);
      });
      pending.buttons.push(button as HTMLButtonElement);
      actions.append(button);
    };
    addButton("Run once", "primary", "runOnce");
    addButton("Allow for this run", "secondary", "allowForRun");
    addButton("Deny", "danger", "deny");

    card.append(title, commandElement, device, state, actions);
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

  function handleEvent(event: AgentEvent): void {
    const op = reduceAgentDockEvent(event);
    switch (op.kind) {
      case "text":
        appendBubble("assistant", op.text);
        break;
      case "toolStart":
        appendToolCard(op.id, op.tool, op.summary, op.statusLabel);
        break;
      case "approvalRequest": {
        const tool = toolCards.get(op.callId);
        if (tool) tool.state.textContent = agentDockToolStatusLabel("awaiting approval");
        appendApprovalCard(op.id, op.callId, op.command);
        break;
      }
      case "toolEnd":
        removePendingApprovalsForCall(op.id);
        finishToolCard(op.id, op.statusLabel, op.output);
        break;
      case "turnComplete":
        clearPendingApprovals();
        busy = false;
        renderComposer();
        if (op.cancelled) appendBubble("note", "Stopped.");
        void refreshIdentity();
        break;
      case "error":
        appendBubble("error", op.message);
        break;
    }
  }

  async function send(): Promise<void> {
    const message = input.value.trim();
    if (!message || busy || !agentDockReady(status) || attachedEnded) return;

    if (!attached) {
      const session = deps.activeSession();
      if (!session) {
        showNotice("Open an SSH session in the active tab to attach the agent.");
        return;
      }
      attached = session;
      attachedEnded = false;
      identity = null;
      renderIdentity();
      renderChip();
      renderNotice();
      try {
        await deps.newConversation(session.id);
      } catch (reason) {
        showNotice(errorMessage(reason));
        return;
      }
      void refreshIdentity();
    }

    if (busy || !attached || attachedEnded) return;

    flashNotice = null;
    renderNotice();
    appendBubble("user", message);
    input.value = "";
    busy = true;
    renderComposer();

    const sessionId = attached.id;
    const turnEpoch = epoch;
    let turnEnded = false;
    const onEvent = (event: AgentEvent) => {
      if (turnEpoch !== epoch) return;
      if (event.type === "turnComplete") turnEnded = true;
      handleEvent(event);
    };

    try {
      await deps.chat(sessionId, message, onEvent);
    } catch (reason) {
      if (turnEpoch === epoch) showNotice(errorMessage(reason));
    } finally {
      if (turnEpoch === epoch && !turnEnded) {
        busy = false;
        renderComposer();
      }
    }
  }

  async function attachToActive(): Promise<void> {
    const session = deps.activeSession();
    if (!session) {
      showNotice("Open an SSH session in the active tab to attach the agent.");
      return;
    }
    if (attached && attached.id === session.id && !attachedEnded) {
      showNotice("Already attached to this session.");
      return;
    }

    epoch += 1;
    if (busy && attached) {
      const previousId = attached.id;
      try {
        await deps.cancel(previousId);
      } catch {
        // A cancelled turn that already ended is fine to ignore here.
      }
    }
    busy = false;
    clearConversation();
    identity = null;
    renderIdentity();
    attached = session;
    attachedEnded = false;
    renderIdentity();
    renderChip();
    renderComposer();

    try {
      await deps.newConversation(session.id);
    } catch (reason) {
      showNotice(errorMessage(reason));
      return;
    }
    showNotice(`Attached to ${session.name}.`);
    renderChip();
    void refreshIdentity();
    if (!input.disabled) input.focus();
  }

  async function refreshIdentity(): Promise<void> {
    if (!attached) {
      identity = null;
      renderIdentity();
      return;
    }
    if (attachedEnded) {
      renderIdentity();
      return;
    }
    const sessionId = attached.id;
    const requestEpoch = epoch;
    let next: AgentDeviceIdentity;
    try {
      next = await deps.deviceIdentity(sessionId);
    } catch {
      renderIdentity();
      return;
    }
    if (!attached || attached.id !== sessionId || epoch !== requestEpoch) return;
    identity = next;
    renderIdentity();
  }

  async function changePlatformOverride(): Promise<void> {
    if (!attached || attachedEnded || overridePending) return;
    const sessionId = attached.id;
    const selected = platformSelect.value;
    const platform: string | null = selected === "" ? null : selected;
    overridePending = true;
    renderIdentity();
    try {
      identity = await deps.setPlatformOverride(sessionId, platform);
    } catch (reason) {
      overridePending = false;
      platformSelect.value = identity?.platform ?? "";
      renderIdentity();
      showNotice(errorMessage(reason));
      return;
    }
    overridePending = false;
    renderIdentity();
  }

  function open(): void {
    panel.hidden = false;
    toggleButton.setAttribute("aria-pressed", "true");
    const pending = refreshStatus();
    void refreshMcpPending();
    void refreshIdentity();
    if (!input.disabled) input.focus();
    void pending.then(() => {
      if (!panel.hidden && !input.disabled) input.focus();
    });
  }

  function close(): void {
    panel.hidden = true;
    toggleButton.setAttribute("aria-pressed", "false");
  }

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
  }

  function sessionEnded(sessionId: string): void {
    if (!attached || attached.id !== sessionId) return;
    attachedEnded = true;
    for (const pending of pendingApprovals.values()) {
      for (const button of pending.buttons) button.disabled = true;
    }
    flashNotice = null;
    renderChip();
    renderIdentity();
    renderNotice();
    renderComposer();
  }

  toggleButton.addEventListener("click", () => toggle());
  minimizeButton.addEventListener("click", () => close());

  attachButton.addEventListener("click", () => {
    void attachToActive();
  });

  platformSelect.addEventListener("change", () => {
    void changePlatformOverride();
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
    if (!busy || !attached) return;
    try {
      await deps.cancel(attached.id);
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

  render();
  toggleButton.setAttribute("aria-pressed", panel.hidden ? "false" : "true");

  return { open, close, toggle, refreshStatus, sessionEnded, mcpApprovalRequested, mcpApprovalResolved };
}
