import { icon, type Icon } from "./icons";

/** A single setting, control, or tool reachable from a settings section. */
export interface SettingsItem {
  /** Element id of the control or launcher the row points at. */
  anchor: string;
  label: string;
  /** Extra words the search matches for this row, beyond the label. */
  terms?: string[];
}

/** One entry in the settings window's left-hand list. */
export interface SettingsSection {
  id: string;
  label: string;
  /** Heading the section is listed under when no search is active. */
  group: string;
  icon: Icon;
  /** One-line description shown under the section title and matched by search. */
  hint: string;
  items: SettingsItem[];
  terms?: string[];
}

/** A section plus the rows that matched the current search. */
export interface SettingsEntry {
  section: SettingsSection;
  items: SettingsItem[];
}

export const settingsLastSectionKey = "sungrazer-ssh.settings.section";

export const settingsSections: SettingsSection[] = [
  {
    id: "appearance",
    label: "Appearance",
    group: "App preferences",
    icon: "gear",
    hint: "Named window themes, accent colour, UI size and density, or follow the system.",
    terms: ["theme", "dark", "light", "colours", "colors", "mode", "system", "appearance", "accent", "font size", "line height", "density", "compact"],
    items: [
      { anchor: "appearance-theme", label: "App theme", terms: ["theme", "midnight", "graphite", "paper", "high contrast", "dark", "light", "system", "terminal", "match", "colour scheme"] },
      { anchor: "appearance-accent-preset", label: "Accent colour", terms: ["accent", "colour", "color", "highlight", "preset"] },
      { anchor: "appearance-accent-custom", label: "Custom accent", terms: ["accent", "colour", "color", "hex"] },
      { anchor: "ui-font-size", label: "UI font size", terms: ["text", "type", "size", "interface", "zoom"] },
      { anchor: "ui-line-height", label: "UI line height", terms: ["spacing", "leading", "typography", "interface"] },
      { anchor: "ui-density", label: "Density", terms: ["compact", "comfortable", "spacing", "rows", "layout"] },
    ],
  },
  {
    id: "schemes",
    label: "Colour schemes",
    group: "App preferences",
    icon: "edit",
    hint: "Import, edit, copy, and delete custom terminal colour schemes.",
    terms: ["colour scheme", "scheme", "theme", "import", "itermcolors", "json", "palette", "custom"],
    items: [
      { anchor: "scheme-import-text", label: "Import scheme text", terms: ["paste", "itermcolors", "windows terminal", "ansi", "json"] },
      { anchor: "scheme-import", label: "Import scheme", terms: ["add", "paste"] },
      { anchor: "scheme-import-file", label: "Choose scheme file", terms: ["upload", "itermcolors", "json"] },
      { anchor: "scheme-import-name", label: "Scheme name", terms: ["title", "label"] },
      { anchor: "custom-scheme-select", label: "Custom scheme", terms: ["edit", "select"] },
      { anchor: "scheme-duplicate", label: "Duplicate built-in", terms: ["copy", "built-in", "new"] },
      { anchor: "scheme-copy", label: "Copy scheme JSON", terms: ["share", "export", "clipboard"] },
      { anchor: "scheme-delete", label: "Delete scheme", terms: ["remove"] },
    ],
  },
  {
    id: "terminal",
    label: "Terminal",
    group: "App preferences",
    icon: "terminal",
    hint: "Colour scheme, font size, scrollback, and startup behaviour.",
    terms: ["theme", "appearance", "font", "scrollback", "startup", "reopen", "session", "colours", "colors"],
    items: [
      { anchor: "terminal-theme", label: "Colour scheme", terms: ["theme", "dark", "light", "solarized", "system"] },
      { anchor: "terminal-font-family", label: "Font family", terms: ["typeface", "monospace", "font"] },
      { anchor: "terminal-line-height", label: "Line height", terms: ["spacing", "leading", "typography"] },
      { anchor: "terminal-font-weight", label: "Font weight", terms: ["typography", "thickness", "bold"] },
      { anchor: "terminal-font-weight-bold", label: "Bold weight", terms: ["typography", "thickness"] },
      { anchor: "terminal-letter-spacing", label: "Letter spacing", terms: ["typography", "tracking"] },
      { anchor: "terminal-font-size", label: "Font size", terms: ["text", "type", "size"] },
      { anchor: "terminal-scrollback", label: "Scrollback lines", terms: ["history", "buffer", "lines"] },
      { anchor: "terminal-padding", label: "Terminal padding", terms: ["spacing", "margin", "inset"] },
      { anchor: "terminal-cursor-style", label: "Cursor style", terms: ["cursor", "caret", "bar", "block", "underline"] },
      { anchor: "terminal-cursor-inactive", label: "Inactive cursor", terms: ["cursor", "caret", "blur"] },
      { anchor: "terminal-cursor-width", label: "Cursor width", terms: ["cursor", "caret", "thickness"] },
      { anchor: "terminal-cursor-blink", label: "Blink the cursor", terms: ["cursor", "blink", "caret"] },
      { anchor: "terminal-contrast-floor", label: "Minimum contrast ratio", terms: ["legibility", "accessibility", "wcag", "aa", "aaa", "readable", "contrast"] },
      { anchor: "terminal-bright-bold", label: "Bold text in bright colours", terms: ["bold", "bright", "bold-in-bright", "boldface"] },
      { anchor: "terminal-bundled-font", label: "Bundled monospace font", terms: ["font", "jetbrains", "typeface", "fallback"] },
      { anchor: "terminal-ligatures", label: "Programming ligatures", terms: ["font", "ligature", "calt", "typography"] },
      { anchor: "terminal-unicode11", label: "Unicode 11 character widths", terms: ["font", "width", "emoji", "unicode"] },
      { anchor: "terminal-webgl", label: "WebGL renderer", terms: ["font", "renderer", "gpu", "performance", "canvas"] },
      { anchor: "terminal-bg-opacity", label: "Background opacity", terms: ["transparent", "translucent", "backdrop", "alpha"] },
      { anchor: "terminal-bg-blur", label: "Background blur", terms: ["backdrop", "glass", "frosted"] },
      { anchor: "terminal-bg-dim", label: "Background image dim", terms: ["backdrop", "legibility", "darken"] },
      { anchor: "terminal-bg-fit", label: "Background image fit", terms: ["backdrop", "cover", "contain", "stretch", "tile"] },
      { anchor: "terminal-bg-image", label: "Choose background image", terms: ["backdrop", "wallpaper", "picture", "upload"] },
      { anchor: "terminal-bg-image-clear", label: "Remove background image", terms: ["backdrop", "clear", "delete"] },
      { anchor: "reopen-devices", label: "Reopen saved device tabs", terms: ["startup", "launch", "restore"] },
    ],
  },
  {
    id: "shortcuts",
    label: "Keyboard shortcuts",
    group: "App preferences",
    icon: "keyboard",
    hint: "Review, change, or reset the keys that drive sessions, tabs, and the terminal.",
    terms: ["keyboard", "shortcut", "keybinding", "accelerator", "hotkey", "keys", "keymap"],
    items: [
      { anchor: "shortcut-filter", label: "Find a shortcut", terms: ["search", "filter", "keys"] },
      { anchor: "shortcut-list", label: "Shortcut list", terms: ["actions", "keys", "bindings"] },
      { anchor: "shortcut-reset-all", label: "Reset all shortcuts", terms: ["defaults", "restore"] },
    ],
  },
  {
    id: "connection",
    label: "Connection defaults",
    group: "App preferences",
    icon: "device",
    hint: "Prefill SSH options and terminal preferences for new devices.",
    terms: ["defaults", "ssh", "options", "port", "username", "keepalive", "compression", "jump host", "logon", "logging"],
    items: [
      { anchor: "connection-options", label: "Default SSH options", terms: ["identity file", "jump host", "keepalive", "compression", "agent forwarding"] },
      { anchor: "device-terminal-options", label: "Default terminal preferences", terms: ["theme", "cursor", "font", "columns", "rows", "term"] },
      { anchor: "dialog-submit", label: "Save defaults", terms: ["apply", "save"] },
      { anchor: "reset-connection-defaults", label: "Reset defaults", terms: ["clear", "restore"] },
    ],
  },
  {
    id: "agent",
    label: "AI Agent",
    group: "App preferences",
    icon: "robot",
    hint: "Configure model providers for the AI Agent, keep API keys in the OS credential store, and edit agent.md to control what it may do.",
    terms: ["agent", "ai", "model", "provider", "endpoint", "api key", "credential", "instructions", "agent.md", "policy", "autonomy", "tools", "permissions", "assistant", "openrouter", "opencode", "opencode go", "open code", "go", "presets"],
    items: [
      { anchor: "agent-provider", label: "Provider", terms: ["provider", "openai", "anthropic", "openrouter", "opencode", "opencode go", "open code", "go", "custom", "select", "preset", "presets"] },
      { anchor: "agent-provider-label", label: "Name", terms: ["name", "label", "custom provider"] },
      { anchor: "agent-base-url", label: "Base URL", terms: ["url", "endpoint", "custom provider"] },
      { anchor: "agent-model", label: "Model", terms: ["model name", "deployment"] },
      { anchor: "agent-fetch-models", label: "Fetch models", terms: ["list", "available", "load"] },
      { anchor: "agent-api-key", label: "API key", terms: ["key", "token", "secret", "credential"] },
      { anchor: "agent-clear-key", label: "Clear key", terms: ["remove", "delete", "secret"] },
      { anchor: "agent-save-provider", label: "Save provider", terms: ["apply", "store", "profile"] },
      { anchor: "agent-test-provider", label: "Test connection", terms: ["check", "latency", "ping", "verify"] },
      { anchor: "agent-set-active-provider", label: "Set active provider", terms: ["use", "default", "active"] },
      { anchor: "agent-delete-provider", label: "Delete provider", terms: ["remove", "profile"] },
      { anchor: "agent-instructions-path", label: "Instructions file path", terms: ["agent.md", "location", "file"] },
      { anchor: "agent-create-instructions", label: "Create instructions template", terms: ["new", "file", "agent.md"] },
      { anchor: "agent-open-instructions", label: "Open instructions file", terms: ["edit", "external", "agent.md"] },
      { anchor: "agent-reload-instructions", label: "Reload instructions", terms: ["discard", "refresh", "file"] },
      { anchor: "agent-instructions-text", label: "Instructions text", terms: ["agent.md", "policy", "editor", "prompt"] },
      { anchor: "agent-save-instructions", label: "Save instructions", terms: ["apply", "write", "agent.md"] },
      { anchor: "agent-policy-status", label: "Policy status", terms: ["policy", "autonomy", "allow", "ask", "deny", "error", "parse"] },
      { anchor: "agent-policy-preset", label: "Policy preset", terms: ["preset", "observer", "diagnostics", "network operator", "restricted production", "lab automation", "custom", "template", "policy"] },
      { anchor: "agent-policy-autonomy", label: "Policy autonomy", terms: ["autonomy", "read-only", "confirm", "auto", "policy"] },
      { anchor: "agent-policy-save", label: "Save policy", terms: ["save", "apply", "write", "agent.md", "policy", "consent", "confirm"] },
      { anchor: "agent-policy-sim-command", label: "Policy simulator command", terms: ["simulator", "simulate", "test command", "policy", "evaluator", "platform", "mcp", "agent"] },
    ],
  },
  {
    id: "mcp",
    label: "MCP Server",
    group: "App preferences",
    icon: "mcp",
    hint: "Expose the agent's terminal tools to an external MCP client over a loopback endpoint with its own bearer token.",
    terms: ["mcp", "model context protocol", "server", "external agent", "harness", "loopback", "port", "token", "bearer", "http", "stdio", "bridge", "client"],
    items: [
      { anchor: "mcp-enabled", label: "Expose an MCP server", terms: ["enable", "server", "toggle", "checkbox"] },
      { anchor: "mcp-port", label: "Port", terms: ["port", "listen", "address"] },
      { anchor: "mcp-save", label: "Save MCP settings", terms: ["apply", "store"] },
      { anchor: "mcp-status", label: "MCP server status", terms: ["running", "listening", "error", "off"] },
      { anchor: "mcp-copy-http", label: "Copy HTTP client config", terms: ["clipboard", "config", "client", "http", "snippet"] },
      { anchor: "mcp-copy-stdio", label: "Copy stdio client config", terms: ["clipboard", "config", "client", "stdio", "bridge", "--mcp"] },
      { anchor: "mcp-rotate", label: "Regenerate token", terms: ["token", "rotate", "reset", "bearer"] },
    ],
  },
  {
    id: "access",
    label: "AI access",
    group: "App preferences",
    icon: "shield",
    hint: "Restrict the agent per device or folder, and give each MCP client its own identity and permissions.",
    terms: ["ai access", "share", "sharing", "mcp client", "client", "token", "permission", "scope", "device policy", "folder policy", "agent.md", "revoke", "inheritance", "restrict", "audit", "history", "decision history"],
    items: [
      { anchor: "scope-global-status", label: "Global policy status", terms: ["agent.md", "global", "policy"] },
      { anchor: "scope-target-kind", label: "Scope target type", terms: ["device", "folder", "scope"] },
      { anchor: "scope-device-select", label: "Scoped device", terms: ["device", "saved device"] },
      { anchor: "scope-folder-input", label: "Scoped folder path", terms: ["folder", "group", "path", "inherit"] },
      { anchor: "scope-policy-text", label: "Scoped policy file", terms: ["agent.md", "policy", "restrict", "override"] },
      { anchor: "scope-save", label: "Save scoped policy", terms: ["save", "apply", "device", "folder"] },
      { anchor: "scope-assignments", label: "Scoped policy list", terms: ["assigned", "policies", "devices", "folders", "delete"] },
      { anchor: "mcp-client-name", label: "MCP client name", terms: ["mcp", "client", "identity", "label"] },
      { anchor: "mcp-client-form", label: "MCP client permissions", terms: ["mcp", "client", "permission", "tools", "run_command", "read_terminal"] },
      { anchor: "mcp-client-create", label: "Create MCP client", terms: ["mcp", "client", "token", "new"] },
      { anchor: "mcp-clients-list", label: "MCP clients", terms: ["mcp", "client", "revoke", "regenerate", "token"] },
      { anchor: "mcp-client-secret", label: "MCP client token", terms: ["token", "secret", "bearer", "copy"] },
      { anchor: "agent-audit-refresh", label: "Audit history refresh", terms: ["audit", "history", "decisions", "log", "refresh"] },
      { anchor: "agent-audit-clear", label: "Audit history clear", terms: ["audit", "history", "decisions", "clear", "delete"] },
      { anchor: "agent-audit-list", label: "Decision history", terms: ["audit", "history", "approved", "denied", "auto", "pseudonymous"] },
    ],
  },
  {
    id: "sftp",
    label: "File transfer",
    group: "App preferences",
    icon: "transfer",
    hint: "Parallel download connections for the File transfer pane.",
    terms: ["sftp", "file transfer", "download", "downloads", "workers", "connections", "streams", "segments", "parallel", "speed"],
    items: [
      { anchor: "sftp-download-workers", label: "Parallel download connections", terms: ["sftp", "download", "workers", "connections", "streams", "segments", "parallel", "speed"] },
    ],
  },
  {
    id: "commands",
    label: "Command Dock",
    group: "Libraries",
    icon: "list",
    hint: "Manage reusable commands and functions for the Command Dock and keep JSON backups.",
    terms: ["commands", "snippets", "library", "panel", "folders", "functions", "scripts", "credentials", "import", "export"],
    items: [
      { anchor: "import-commands", label: "Import commands", terms: ["json", "backup"] },
      { anchor: "export-commands", label: "Export commands", terms: ["json", "backup", "save"] },
    ],
  },
  {
    id: "keywords",
    label: "Keyword highlighting",
    group: "Libraries",
    icon: "edit",
    hint: "Named keyword sets that colour terminal output.",
    terms: ["highlight", "colour", "color", "regex", "keywords", "ini"],
    items: [
      { anchor: "keyword-sets", label: "Keyword sets", terms: ["rules", "sets"] },
      { anchor: "keyword-name", label: "Add a keyword set", terms: ["new", "name"] },
      { anchor: "keyword-import", label: "Import .ini file", terms: ["securecrt", "import"] },
    ],
  },
  {
    id: "vault",
    label: "Credential vault",
    group: "Libraries",
    icon: "lock",
    hint: "Saved logins used by devices and Express connect.",
    terms: ["password", "login", "credentials", "secrets", "vault"],
    items: [
      { anchor: "vault-entries", label: "Saved logins", terms: ["passwords", "credentials"] },
      { anchor: "vault-search", label: "Find a saved login", terms: ["search", "filter"] },
      { anchor: "new-credential", label: "New login", terms: ["add", "password"] },
    ],
  },
  {
    id: "known-hosts",
    label: "Known hosts",
    group: "Libraries",
    icon: "shield",
    hint: "Review and remove entries from the OpenSSH known_hosts file.",
    terms: ["host key", "fingerprint", "known_hosts", "ssh", "trust"],
    items: [
      { anchor: "known-hosts-list", label: "Host entries", terms: ["keys", "fingerprints"] },
      { anchor: "known-hosts-search", label: "Filter hosts", terms: ["search"] },
      { anchor: "known-hosts-refresh", label: "Refresh host list", terms: ["reload"] },
    ],
  },
  {
    id: "sync",
    label: "Sync",
    group: "Data",
    icon: "refresh",
    hint: "Keep your devices, saved logins, and workspace settings — terminal preferences, appearance, commands, shortcuts, snapshots, notes, and layouts — in step across computers, end-to-end encrypted. Cloud folder and WebDAV sync are free; the $5/month relay only covers its running costs.",
    terms: ["sync", "devices", "logins", "settings", "workspace", "preferences", "appearance", "commands", "shortcuts", "snapshots", "notes", "layout", "cloud", "webdav", "relay", "subscription", "backup", "passphrase", "encrypted", "multiple computers", "free", "price", "cost", "operating costs", "account key", "recover", "lost key", "reset key", "billing", "cancel subscription", "invoice", "mfa", "multi-factor", "two-factor", "2fa", "authenticator", "totp", "recovery codes", "device token", "reauthorize", "signed-in devices", "sign out", "revoke", "disable mfa", "turn off mfa", "regenerate"],
    items: [
      { anchor: "sync-provider", label: "Sync with", terms: ["provider", "cloud", "folder", "webdav", "relay", "subscription"] },
      { anchor: "sync-folder", label: "Folder", terms: ["cloud", "folder", "browse"] },
      { anchor: "sync-webdav-url", label: "WebDAV server", terms: ["url", "nextcloud", "username", "password"] },
      { anchor: "sync-relay-url", label: "Sungrazer Sync", terms: ["relay", "server", "account key", "subscription", "$5"] },
      { anchor: "sync-mfa-setup", label: "Set up MFA", terms: ["mfa", "multi-factor", "two-factor", "2fa", "authenticator", "totp", "recovery codes"] },
      { anchor: "sync-mfa-signin", label: "Sign in with MFA", terms: ["mfa", "sign in", "authorize", "authenticator", "totp", "recovery code", "reauth", "reauthorize"] },
      { anchor: "sync-devices-list", label: "Signed-in devices", terms: ["devices", "computers", "signed in", "authorized", "revoke", "sign out", "device token"] },
      { anchor: "sync-revoke-others", label: "Sign out other devices", terms: ["revoke others", "sign out all", "devices", "computers"] },
      { anchor: "sync-logout-this-device", label: "Sign out this device", terms: ["logout", "sign out", "disconnect", "revoke current device", "device token"] },
      { anchor: "sync-mfa-regenerate", label: "Regenerate MFA recovery codes", terms: ["mfa", "recovery codes", "regenerate", "rotate", "new codes", "lost authenticator"] },
      { anchor: "sync-mfa-disable", label: "Turn off MFA", terms: ["mfa", "disable", "turn off", "remove", "authenticator", "recovery codes"] },
      { anchor: "sync-recovery-hint", label: "Recover account key", terms: ["recover", "lost key", "reset", "email", "noreply@sungrazer.dev"] },
      { anchor: "sync-billing-hint", label: "Manage billing", terms: ["billing", "cancel subscription", "invoice", "payment method", "card", "portal"] },
      { anchor: "sync-device-name", label: "Device name", terms: ["computer", "name"] },
      { anchor: "sync-passphrase", label: "Sync passphrase", terms: ["password", "create", "join", "encryption"] },
      { anchor: "sync-use-recovery-code", label: "Use recovery code", terms: ["recovery", "join", "forgot passphrase"] },
      { anchor: "sync-include-credentials", label: "Sync saved logins", terms: ["credentials", "passwords", "vault"] },
      { anchor: "sync-setup-submit", label: "Set up sync", terms: ["create", "join"] },
      { anchor: "sync-now", label: "Sync now", terms: ["run", "push", "pull"] },
      { anchor: "sync-disconnect", label: "Disconnect sync", terms: ["stop", "remove", "turn off"] },
    ],
  },
  {
    id: "transfer",
    label: "Import and export",
    group: "Data",
    icon: "transfer",
    hint: "Move saved devices between Sungrazer SSH and other tools.",
    terms: ["import", "export", "backup", "csv", "json", "mobaxterm", "putty", "securecrt", "password", "credentials", "logins"],
    items: [
      { anchor: "import-devices", label: "Import devices", terms: ["csv", "json", "securecrt", "mobaxterm", "putty", "password", "logins"] },
      { anchor: "export-devices", label: "Export devices", terms: ["backup", "json", "passphrase", "password", "credentials", "logins"] },
    ],
  },
  {
    id: "diagnostics",
    label: "Diagnostics",
    group: "About",
    icon: "list",
    hint: "Application log and Debug mode for troubleshooting startup, connection, and update problems.",
    terms: ["log", "logs", "troubleshoot", "troubleshooting", "support", "error", "crash", "diagnostics", "debug", "verbose"],
    items: [
      { anchor: "diagnostic-log-path", label: "Log file", terms: ["path", "location", "file"] },
      { anchor: "reveal-diagnostic-log", label: "Show in folder", terms: ["open", "reveal", "explorer", "finder"] },
      { anchor: "diagnostic-debug-mode", label: "Debug mode", terms: ["verbose", "debug", "detailed", "level", "trace", "diagnose"] },
    ],
  },
  {
    id: "updates",
    label: "Updates",
    group: "About",
    icon: "refresh",
    hint: "Check GitHub for new releases and choose which channels to follow.",
    terms: ["version", "release", "pre-release", "upgrade", "channel"],
    items: [
      { anchor: "update-check", label: "Check for updates", terms: ["version", "release"] },
      { anchor: "update-auto", label: "Check on startup", terms: ["automatic", "launch"] },
      { anchor: "update-prereleases", label: "Include pre-releases", terms: ["release candidate", "channel"] },
    ],
  },
];

const normalize = (value: string): string => value.toLowerCase().replace(/\s+/g, " ").trim();

function sectionWords(section: SettingsSection): string {
  return normalize([section.label, section.group, section.hint, ...(section.terms ?? [])].join(" "));
}

function itemWords(section: SettingsSection, item: SettingsItem): string {
  return normalize([section.label, section.group, item.label, ...(item.terms ?? [])].join(" "));
}

/**
 * Filter the settings sections for a search query. Every whitespace-separated
 * token must match somewhere in the section, or in one of its rows.
 */
export function filterSettings(query: string, sections: SettingsSection[] = settingsSections): SettingsEntry[] {
  const tokens = normalize(query).split(" ").filter(Boolean);
  if (!tokens.length) return sections.map((section) => ({ section, items: [] }));
  const entries: SettingsEntry[] = [];
  for (const section of sections) {
    const words = sectionWords(section);
    const sectionMatch = tokens.every((token) => words.includes(token));
    const items = section.items.filter((item) => {
      const text = itemWords(section, item);
      return tokens.every((token) => text.includes(token));
    });
    if (sectionMatch || items.length) entries.push({ section, items });
  }
  return entries;
}

export function settingsSection(id: string): SettingsSection | undefined {
  return settingsSections.find((section) => section.id === id);
}

export interface SettingsWindowOptions {
  dialog: HTMLDialogElement;
  rail: HTMLElement;
  panes: HTMLElement;
  search: HTMLInputElement;
  clear: HTMLButtonElement;
  empty: HTMLElement;
  versionLabel?: HTMLElement | null;
  version?: string;
  /** Called when a section is shown, so its pane can refresh its values. */
  onShow?: (sectionId: string) => void;
  storage?: Pick<Storage, "getItem" | "setItem">;
}

export interface SettingsWindowHandle {
  /** Open the window, restoring the last used section unless one is given. */
  open(sectionId?: string): void;
  /** Show a section in an already open window. */
  show(sectionId: string): void;
  /** Reveal a section and flash the control a row points at. */
  reveal(sectionId: string, anchor: string): void;
  readonly section: string;
}

const focusable = "input:not([type=hidden]), select, textarea, button";

export function bindSettingsWindow(options: SettingsWindowOptions): SettingsWindowHandle {
  const { dialog, rail, panes, search, clear, empty } = options;
  const storage = options.storage ?? window.localStorage;
  if (options.versionLabel && options.version) options.versionLabel.textContent = `Version ${options.version}`;
  let current = "terminal";
  let entries: SettingsEntry[] = filterSettings("");

  const paneFor = (id: string): HTMLElement | null => panes.querySelector<HTMLElement>(`[data-settings-pane="${id}"]`);

  function paintPanes(): void {
    for (const pane of panes.querySelectorAll<HTMLElement>("[data-settings-pane]")) {
      const active = pane.dataset.settingsPane === current;
      pane.hidden = !active;
      pane.classList.toggle("active", active);
    }
    for (const button of rail.querySelectorAll<HTMLButtonElement>(".settings-section[data-section]")) {
      const active = button.dataset.section === current;
      button.classList.toggle("selected", active);
      if (active) button.setAttribute("aria-current", "true");
      else button.removeAttribute("aria-current");
    }
  }

  function show(id: string): void {
    const section = settingsSection(id);
    if (!section || !paneFor(id)) return;
    const changed = id !== current;
    current = id;
    storage.setItem(settingsLastSectionKey, id);
    paintPanes();
    if (changed) options.onShow?.(id);
  }

  function flash(anchor: string): void {
    const target = document.getElementById(anchor);
    if (!target) return;
    target.scrollIntoView({ block: "center" });
    if (target.matches(focusable)) target.focus({ preventScroll: true });
    target.classList.remove("settings-flash");
    // Restart the highlight animation when the same row is chosen twice.
    void target.offsetWidth;
    target.classList.add("settings-flash");
    window.setTimeout(() => target.classList.remove("settings-flash"), 1200);
  }

  function reveal(sectionId: string, anchor: string): void {
    show(sectionId);
    flash(anchor);
  }

  function sectionButton(section: SettingsSection): HTMLButtonElement {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "settings-section";
    button.dataset.section = section.id;
    button.setAttribute("aria-controls", `settings-pane-${section.id}`);
    const glyph = document.createElement("span");
    glyph.className = "settings-section-icon";
    glyph.innerHTML = icon(section.icon);
    const label = document.createElement("span");
    label.className = "settings-section-label";
    label.textContent = section.label;
    button.append(glyph, label);
    return button;
  }

  function hitButton(section: SettingsSection, anchor: string, label: string): HTMLButtonElement {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "settings-hit";
    button.dataset.section = section.id;
    button.dataset.anchor = anchor;
    button.textContent = label;
    return button;
  }

  function render(): void {
    const query = search.value;
    entries = filterSettings(query);
    clear.hidden = !query;
    empty.hidden = entries.length > 0;
    panes.hidden = entries.length === 0;

    const fragment = document.createDocumentFragment();
    let group = "";
    for (const entry of entries) {
      if (!query && entry.section.group !== group) {
        group = entry.section.group;
        const heading = document.createElement("p");
        heading.className = "settings-group";
        heading.textContent = group;
        fragment.append(heading);
      }
      fragment.append(sectionButton(entry.section));
      for (const item of entry.items) fragment.append(hitButton(entry.section, item.anchor, item.label));
    }
    rail.replaceChildren(fragment);

    if (!entries.length) return;
    const stillListed = entries.some((entry) => entry.section.id === current);
    show(stillListed ? current : entries[0].section.id);
  }

  function moveFocus(step: number): void {
    const buttons = [...rail.querySelectorAll<HTMLButtonElement>("button[data-section]")];
    if (!buttons.length) return;
    const index = buttons.indexOf(document.activeElement as HTMLButtonElement);
    const next = buttons[(index + step + buttons.length) % buttons.length];
    next.focus();
  }

  rail.addEventListener("click", (event) => {
    const button = event.target instanceof Element ? event.target.closest<HTMLButtonElement>("button[data-section]") : null;
    if (!button) return;
    if (button.dataset.anchor) reveal(button.dataset.section!, button.dataset.anchor);
    else show(button.dataset.section!);
  });

  rail.addEventListener("keydown", (event) => {
    const button = event.target instanceof HTMLButtonElement ? event.target : null;
    if (!button) return;
    if (event.key === "ArrowDown") { event.preventDefault(); moveFocus(1); }
    else if (event.key === "ArrowUp") { event.preventDefault(); moveFocus(-1); }
    else if (event.key === "Home") { event.preventDefault(); rail.querySelector<HTMLButtonElement>("button[data-section]")?.focus(); }
    else if (event.key === "Escape") {
      event.preventDefault();
      search.focus();
    }
  });

  search.addEventListener("input", render);
  search.addEventListener("keydown", (event) => {
    if (event.key === "ArrowDown" || event.key === "Enter") {
      event.preventDefault();
      const first = rail.querySelector<HTMLButtonElement>("button[data-section]");
      if (first) first.focus();
    } else if (event.key === "Escape" && search.value) {
      event.preventDefault();
      search.value = "";
      render();
    }
  });
  clear.addEventListener("click", () => {
    search.value = "";
    render();
    search.focus();
  });

  render();
  const stored = storage.getItem(settingsLastSectionKey);
  if (stored && settingsSection(stored)) current = stored;
  paintPanes();

  return {
    get section() {
      return current;
    },
    show,
    reveal,
    open(sectionId) {
      search.value = "";
      render();
      show(sectionId ?? (storage.getItem(settingsLastSectionKey) ?? current));
      options.onShow?.(current);
      if (!dialog.open) dialog.showModal();
      search.focus();
    },
  };
}
