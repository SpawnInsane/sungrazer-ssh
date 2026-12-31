import type { McpConfigKind, McpStatus } from "./desktop";

export const MCP_PORT_MIN = 1024;
export const MCP_PORT_MAX = 65535;

/** Parse the MCP port field; only whole numbers in 1024-65535 are accepted. */
export function parseMcpPort(value: string): number | null {
  const trimmed = value.trim();
  if (!/^\d+$/.test(trimmed)) return null;
  const port = Number(trimmed);
  if (!Number.isInteger(port) || port < MCP_PORT_MIN || port > MCP_PORT_MAX) return null;
  return port;
}

export interface FormattedMcpStatus {
  text: string;
  error: boolean;
}

export function formatMcpStatus(status: McpStatus): FormattedMcpStatus {
  if (status.running) {
    const url = status.url ?? `http://127.0.0.1:${status.port}`;
    return { text: `Listening on ${url}`, error: false };
  }
  if (status.enabled) {
    if (status.error) return { text: status.error, error: true };
    return { text: "MCP server is not running.", error: false };
  }
  return { text: "MCP server is off.", error: false };
}

export interface McpSettingsDeps {
  mcpStatus: () => Promise<McpStatus>;
  updateMcp: (enabled: boolean, port: number) => Promise<McpStatus>;
  copyMcpConfig: (kind: McpConfigKind) => Promise<void>;
  regenerateMcpToken: () => Promise<McpStatus>;
}

export function bindMcpSettings(deps: McpSettingsDeps) {
  const get = <T extends HTMLElement = HTMLElement>(id: string): T => {
    const element = document.getElementById(id);
    if (!element) {
      throw new Error(`MCP settings are missing the #${id} element.`);
    }
    return element as T;
  };

  const mcpEnabled = get<HTMLInputElement>("mcp-enabled");
  const mcpPort = get<HTMLInputElement>("mcp-port");
  const mcpSaveButton = get<HTMLButtonElement>("mcp-save");
  const mcpStatusLine = get("mcp-status");
  const mcpCopyHttpButton = get<HTMLButtonElement>("mcp-copy-http");
  const mcpCopyStdioButton = get<HTMLButtonElement>("mcp-copy-stdio");
  const mcpRotateButton = get<HTMLButtonElement>("mcp-rotate");

  function errorMessage(reason: unknown): string {
    return reason instanceof Error ? reason.message : String(reason);
  }

  function showMcpStatusText(text: string, isError = false): void {
    mcpStatusLine.textContent = text;
    mcpStatusLine.classList.toggle("form-error", isError);
  }

  function applyMcpStatus(status: McpStatus): void {
    mcpEnabled.checked = status.enabled;
    mcpPort.value = String(status.port);
    const formatted = formatMcpStatus(status);
    showMcpStatusText(formatted.text, formatted.error);
  }

  async function refresh(): Promise<void> {
    try {
      const status = await deps.mcpStatus();
      applyMcpStatus(status);
    } catch (reason) {
      showMcpStatusText(errorMessage(reason), true);
    }
  }

  mcpSaveButton.addEventListener("click", async () => {
    const port = parseMcpPort(mcpPort.value);
    if (port === null) {
      showMcpStatusText(`Enter a port between ${MCP_PORT_MIN} and ${MCP_PORT_MAX}.`, true);
      return;
    }
    mcpSaveButton.disabled = true;
    try {
      const status = await deps.updateMcp(mcpEnabled.checked, port);
      applyMcpStatus(status);
    } catch (reason) {
      showMcpStatusText(errorMessage(reason), true);
    } finally {
      mcpSaveButton.disabled = false;
    }
  });

  mcpCopyHttpButton.addEventListener("click", async () => {
    try {
      await deps.copyMcpConfig("http");
      showMcpStatusText("Copied the HTTP client configuration.");
    } catch (reason) {
      showMcpStatusText(errorMessage(reason), true);
    }
  });

  mcpCopyStdioButton.addEventListener("click", async () => {
    try {
      await deps.copyMcpConfig("stdio");
      showMcpStatusText("Copied the stdio client configuration.");
    } catch (reason) {
      showMcpStatusText(errorMessage(reason), true);
    }
  });

  mcpRotateButton.addEventListener("click", async () => {
    mcpRotateButton.disabled = true;
    try {
      const status = await deps.regenerateMcpToken();
      applyMcpStatus(status);
      const formatted = formatMcpStatus(status);
      const notice = "Token regenerated. Copy the HTTP client configuration again.";
      if (formatted.error) {
        showMcpStatusText(`${formatted.text} ${notice}`, true);
      } else {
        showMcpStatusText(notice);
      }
    } catch (reason) {
      showMcpStatusText(errorMessage(reason), true);
    } finally {
      mcpRotateButton.disabled = false;
    }
  });

  return { refresh };
}
