import { describe, expect, it } from "vitest";
import indexHtml from "../index.html?raw";
import {
  bindMcpSettings,
  formatMcpStatus,
  parseMcpPort,
  type McpSettingsDeps,
} from "./mcp-settings";
import type { McpStatus } from "./desktop";

function sampleMcp(overrides: Partial<McpStatus> = {}): McpStatus {
  return {
    enabled: false,
    running: false,
    port: 47125,
    url: null,
    error: null,
    ...overrides,
  };
}

describe("mcp settings helpers", () => {
  it("validates the MCP port range", () => {
    expect(parseMcpPort("1024")).toBe(1024);
    expect(parseMcpPort(" 51234 ")).toBe(51234);
    expect(parseMcpPort("65535")).toBe(65535);
    expect(parseMcpPort("1023")).toBeNull();
    expect(parseMcpPort("65536")).toBeNull();
    expect(parseMcpPort("80")).toBeNull();
    expect(parseMcpPort("")).toBeNull();
    expect(parseMcpPort("abc")).toBeNull();
    expect(parseMcpPort("12.5")).toBeNull();
    expect(parseMcpPort("-1")).toBeNull();
  });

  it("formats the MCP server status for off, running, and error states", () => {
    expect(formatMcpStatus(sampleMcp())).toEqual({ text: "MCP server is off.", error: false });
    expect(
      formatMcpStatus(
        sampleMcp({ enabled: true, running: true, port: 51234, url: "http://127.0.0.1:51234/mcp" }),
      ),
    ).toEqual({ text: "Listening on http://127.0.0.1:51234/mcp", error: false });
    expect(
      formatMcpStatus(
        sampleMcp({ enabled: true, running: false, port: 51234, error: "Port 51234 is already in use." }),
      ),
    ).toEqual({ text: "Port 51234 is already in use.", error: true });
    expect(formatMcpStatus(sampleMcp({ enabled: true }))).toEqual({
      text: "MCP server is not running.",
      error: false,
    });
  });
});

const mcpElementIds = [
  "mcp-enabled",
  "mcp-port",
  "mcp-save",
  "mcp-status",
  "mcp-copy-http",
  "mcp-copy-stdio",
  "mcp-rotate",
];

describe("mcp settings markup contract", () => {
  it("keeps every MCP settings element id present and unique in index.html", () => {
    const ids = [...indexHtml.matchAll(/\bid=["']([^"']+)["']/g)].map((match) => match[1]);
    for (const id of mcpElementIds) {
      expect(ids.filter((candidate) => candidate === id)).toHaveLength(1);
    }
  });
});

class FakeElement {
  hidden = false;
  disabled = false;
  checked = false;
  textContent = "";
  value = "";
  listeners = new Map<string, Array<(event: unknown) => unknown>>();
  children: FakeElement[] = [];
  private classes = new Set<string>();
  readonly classList = {
    toggle: (name: string, force?: boolean): boolean => {
      const on = force === undefined ? !this.classes.has(name) : force;
      if (on) this.classes.add(name);
      else this.classes.delete(name);
      return on;
    },
    contains: (name: string): boolean => this.classes.has(name),
  };

  constructor(readonly id: string) {}

  addEventListener(type: string, listener: (event: unknown) => unknown): void {
    const handlers = this.listeners.get(type) ?? [];
    handlers.push(listener);
    this.listeners.set(type, handlers);
  }

  async dispatch(type: string, event: unknown = {}): Promise<void> {
    for (const handler of this.listeners.get(type) ?? []) {
      await handler(event);
    }
  }

  append(...nodes: FakeElement[]): void {
    this.children.push(...nodes);
  }

  replaceChildren(...nodes: FakeElement[]): void {
    this.children = [...nodes];
  }
}

function installMcpDom(omitId?: string): Map<string, FakeElement> {
  const elements = new Map<string, FakeElement>();
  for (const id of mcpElementIds) {
    if (id === omitId) continue;
    elements.set(id, new FakeElement(id));
  }
  const documentLike = {
    getElementById: (id: string) => elements.get(id) ?? null,
    createElement: (tag: string) => new FakeElement(tag),
  };
  (globalThis as unknown as { document: unknown }).document = documentLike;
  return elements;
}

function testDeps(overrides: Partial<McpSettingsDeps> = {}): McpSettingsDeps {
  return {
    mcpStatus: async () => sampleMcp(),
    updateMcp: async () => sampleMcp(),
    copyMcpConfig: async () => undefined,
    regenerateMcpToken: async () => sampleMcp(),
    ...overrides,
  };
}

describe("mcp settings binding", () => {
  it("names the missing element instead of attaching listeners to null", () => {
    installMcpDom("mcp-status");
    expect(() => bindMcpSettings(testDeps())).toThrow(/#mcp-status/);
  });

  it("renders the MCP server status for off, running, and bind-error states", async () => {
    const elements = installMcpDom();
    let current = sampleMcp();
    const deps = testDeps({ mcpStatus: async () => current });
    const settings = bindMcpSettings(deps);
    await settings.refresh();

    const status = elements.get("mcp-status")!;
    expect(status.textContent).toBe("MCP server is off.");
    expect(status.classList.contains("form-error")).toBe(false);
    expect(elements.get("mcp-enabled")!.checked).toBe(false);
    expect(elements.get("mcp-port")!.value).toBe("47125");

    current = sampleMcp({
      enabled: true,
      running: true,
      port: 51234,
      url: "http://127.0.0.1:51234/mcp",
    });
    await settings.refresh();
    expect(status.textContent).toBe("Listening on http://127.0.0.1:51234/mcp");
    expect(status.classList.contains("form-error")).toBe(false);
    expect(elements.get("mcp-enabled")!.checked).toBe(true);
    expect(elements.get("mcp-port")!.value).toBe("51234");

    current = sampleMcp({
      enabled: true,
      running: false,
      port: 51234,
      error: "Port 51234 is already in use.",
    });
    await settings.refresh();
    expect(status.textContent).toBe("Port 51234 is already in use.");
    expect(status.classList.contains("form-error")).toBe(true);
  });

  it("surfaces MCP status errors without breaking the pane", async () => {
    const elements = installMcpDom();
    const deps = testDeps({
      mcpStatus: async () => {
        throw "MCP status is unavailable.";
      },
    });
    const settings = bindMcpSettings(deps);
    await settings.refresh();

    const mcpStatus = elements.get("mcp-status")!;
    expect(mcpStatus.textContent).toBe("MCP status is unavailable.");
    expect(mcpStatus.classList.contains("form-error")).toBe(true);
  });

  it("saves MCP settings with the checkbox and port, disabling Save while waiting", async () => {
    const elements = installMcpDom();
    const calls: Array<[boolean, number]> = [];
    let release: (() => void) | null = null;
    const deps = testDeps({
      updateMcp: async (enabled, port) => {
        calls.push([enabled, port]);
        await new Promise<void>((resolve) => {
          release = resolve;
        });
        return sampleMcp({
          enabled,
          running: enabled,
          port,
          url: enabled ? `http://127.0.0.1:${port}/mcp` : null,
        });
      },
    });
    const settings = bindMcpSettings(deps);
    await settings.refresh();

    elements.get("mcp-enabled")!.checked = true;
    elements.get("mcp-port")!.value = "52000";
    const click = elements.get("mcp-save")!.dispatch("click");
    expect(elements.get("mcp-save")!.disabled).toBe(true);
    release!();
    await click;

    expect(calls).toEqual([[true, 52000]]);
    expect(elements.get("mcp-save")!.disabled).toBe(false);
    expect(elements.get("mcp-status")!.textContent).toBe(
      "Listening on http://127.0.0.1:52000/mcp",
    );
    expect(elements.get("mcp-port")!.value).toBe("52000");
  });

  it("shows an error and does not call updateMcp for an invalid port", async () => {
    const elements = installMcpDom();
    let calls = 0;
    const deps = testDeps({
      updateMcp: async () => {
        calls += 1;
        return sampleMcp();
      },
    });
    const settings = bindMcpSettings(deps);
    await settings.refresh();
    elements.get("mcp-enabled")!.checked = true;

    for (const port of ["80", "65536", "abc", "1.5", ""]) {
      elements.get("mcp-port")!.value = port;
      await elements.get("mcp-save")!.dispatch("click");
      const status = elements.get("mcp-status")!;
      expect(status.textContent).toBe("Enter a port between 1024 and 65535.");
      expect(status.classList.contains("form-error")).toBe(true);
    }
    expect(calls).toBe(0);
    expect(elements.get("mcp-save")!.disabled).toBe(false);
  });

  it("shows updateMcp bind failures through the MCP status line", async () => {
    const elements = installMcpDom();
    const deps = testDeps({
      updateMcp: async () => {
        throw "Port 51234 is already in use.";
      },
    });
    const settings = bindMcpSettings(deps);
    await settings.refresh();
    elements.get("mcp-port")!.value = "51234";
    await elements.get("mcp-save")!.dispatch("click");

    const status = elements.get("mcp-status")!;
    expect(status.textContent).toBe("Port 51234 is already in use.");
    expect(status.classList.contains("form-error")).toBe(true);
    expect(elements.get("mcp-save")!.disabled).toBe(false);
  });

  it("copies the HTTP and stdio client configurations with a confirmation notice", async () => {
    const elements = installMcpDom();
    const copied: string[] = [];
    const deps = testDeps({
      copyMcpConfig: async (kind) => {
        copied.push(kind);
      },
    });
    const settings = bindMcpSettings(deps);
    await settings.refresh();

    await elements.get("mcp-copy-http")!.dispatch("click");
    expect(elements.get("mcp-status")!.textContent).toBe(
      "Copied the HTTP client configuration.",
    );
    expect(elements.get("mcp-status")!.classList.contains("form-error")).toBe(false);

    await elements.get("mcp-copy-stdio")!.dispatch("click");
    expect(elements.get("mcp-status")!.textContent).toBe(
      "Copied the stdio client configuration.",
    );
    expect(copied).toEqual(["http", "stdio"]);
  });

  it("shows copy failures through the MCP status line", async () => {
    const elements = installMcpDom();
    const deps = testDeps({
      copyMcpConfig: async () => {
        throw "Clipboard is unavailable.";
      },
    });
    const settings = bindMcpSettings(deps);
    await settings.refresh();
    await elements.get("mcp-copy-http")!.dispatch("click");

    const status = elements.get("mcp-status")!;
    expect(status.textContent).toBe("Clipboard is unavailable.");
    expect(status.classList.contains("form-error")).toBe(true);
  });

  it("preserves an MCP status error reported while rotating the token", async () => {
    const elements = installMcpDom();
    const deps = testDeps({
      regenerateMcpToken: async () => sampleMcp({
        enabled: true,
        running: false,
        port: 51234,
        error: "Port 51234 is already in use.",
      }),
    });
    const settings = bindMcpSettings(deps);
    await settings.refresh();
    await elements.get("mcp-rotate")!.dispatch("click");

    const status = elements.get("mcp-status")!;
    expect(status.textContent).toContain("Port 51234 is already in use.");
    expect(status.textContent).toContain("Token regenerated.");
    expect(status.classList.contains("form-error")).toBe(true);
    expect(elements.get("mcp-rotate")!.disabled).toBe(false);
  });

  it("regenerates the MCP token, applies the status, and notes existing configs need the new token", async () => {
    const elements = installMcpDom();
    let rotated = 0;
    const deps = testDeps({
      regenerateMcpToken: async () => {
        rotated += 1;
        return sampleMcp({
          enabled: true,
          running: true,
          port: 51234,
          url: "http://127.0.0.1:51234/mcp",
        });
      },
    });
    const settings = bindMcpSettings(deps);
    await settings.refresh();
    await elements.get("mcp-rotate")!.dispatch("click");

    expect(rotated).toBe(1);
    expect(elements.get("mcp-status")!.textContent).toBe(
      "Token regenerated. Copy the HTTP client configuration again.",
    );
    expect(elements.get("mcp-status")!.classList.contains("form-error")).toBe(false);
    expect(elements.get("mcp-enabled")!.checked).toBe(true);
    expect(elements.get("mcp-port")!.value).toBe("51234");
    expect(elements.get("mcp-rotate")!.disabled).toBe(false);
  });
});
