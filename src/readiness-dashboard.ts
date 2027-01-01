import type { Endpoint, Profile, SessionCipher, SshCapabilities } from "./desktop";
import {
  assessCrypto,
  type ComponentReadiness,
  type ComponentStatus,
  type CryptoAdvisory,
  type CryptoReadiness,
  type LookupFamily,
} from "./crypto-readiness";
import { cipherName } from "./session-cipher";

/** Hard limits that keep observation state and exports bounded. */
export const READINESS_LIMITS = {
  /** Open sessions retained in memory; the oldest is evicted first. */
  sessions: 256,
  /** Jump hops shown per destination; additional hops are omitted. */
  jumpHops: 8,
  /** Device observations retained for ids that are no longer in the saved library. */
  deviceObservations: 1024,
  /** Maximum characters kept from names, labels, and capability names. */
  text: 300,
  /** Maximum rows in one CSV or JSON export. */
  exportRows: 2000,
} as const;

export type ReadinessStatusFilter =
  | "all"
  | "active"
  | "unseen"
  | "observed"
  | "post-quantum"
  | "classical"
  | "legacy"
  | "unverified";

const STATUS_FILTERS: readonly ReadinessStatusFilter[] = [
  "all",
  "active",
  "unseen",
  "observed",
  "post-quantum",
  "classical",
  "legacy",
  "unverified",
];

export interface JumpHopStatus {
  hop: number;
  status: "unverified";
  label: "Unverified";
}

export interface ReadinessComponentView {
  /** Short display name, such as `MLKEM768X25519-SHA256`. */
  algorithm: string;
  /** Exact wire name used by the shared registry lookup. */
  wireName: string;
  family: LookupFamily;
  status: ComponentStatus;
  statusLabel: string;
  legacy: boolean;
  advisory: CryptoAdvisory | null;
}

export interface UserAuthenticationView {
  status: "unverified";
  label: "Unverified";
  detail: string;
}

export interface ReadinessCipherView {
  clientToServer: string;
  serverToClient: string;
  clientMac: string;
  serverMac: string;
}

export interface ReadinessDeviceRow {
  id: string;
  name: string;
  group: string;
  protocol: "ssh" | "sftp";
  state: "unseen" | "observed" | "active";
  keyExchange: ReadinessComponentView | null;
  serverAuthentication: ReadinessComponentView | null;
  userAuthentication: UserAuthenticationView;
  jumps: JumpHopStatus[];
  activeSessions: number;
  observations: number;
  rekeys: number;
  lastObservedAt: number | null;
  advisories: string[];
}

export interface ReadinessSessionRow {
  sessionId: string;
  profileId: string | null;
  label: string;
  deviceName: string | null;
  group: string;
  protocol: "ssh" | "sftp" | null;
  state: "active";
  keyExchange: ReadinessComponentView;
  serverAuthentication: ReadinessComponentView;
  userAuthentication: UserAuthenticationView;
  jumps: JumpHopStatus[];
  cipher: ReadinessCipherView;
  observations: number;
  rekeys: number;
  observedAt: number;
}

export interface ReadinessCounts {
  savedDevices: number;
  observedDevices: number;
  unseenDevices: number;
  activeSessions: number;
  legacyDevices: number;
  unverifiedDevices: number;
}

export interface LocalOpenSshSummary {
  available: boolean;
  version: string | null;
  postQuantumKeyExchange: string[];
  postQuantumHostKeys: string[];
  keyExchangeCount: number;
  hostKeyCount: number;
  text: string;
}

export interface ReadinessSnapshot {
  devices: ReadinessDeviceRow[];
  sessions: ReadinessSessionRow[];
  counts: ReadinessCounts;
  localOpenSsh: LocalOpenSshSummary;
  query: string;
  filter: ReadinessStatusFilter;
}

export interface ReadinessExportComponent {
  algorithm: string;
  wireName: string;
  family: LookupFamily;
  status: ComponentStatus;
  advisory: string | null;
}

export interface ReadinessExportDevice {
  name: string;
  group: string;
  protocol: "ssh" | "sftp";
  state: "unseen" | "observed" | "active";
  keyExchange: ReadinessExportComponent | null;
  serverAuthentication: ReadinessExportComponent | null;
  userAuthentication: { status: "unverified"; label: "Unverified" };
  jumpHops: Array<{ hop: number; status: "unverified" }>;
  activeSessions: number;
  observations: number;
  rekeys: number;
  lastObservedAt: string | null;
}

export interface ReadinessExportSession {
  device: string;
  group: string;
  protocol: "ssh" | "sftp" | null;
  keyExchange: ReadinessExportComponent;
  serverAuthentication: ReadinessExportComponent;
  userAuthentication: { status: "unverified"; label: "Unverified" };
  cipher: ReadinessCipherView;
  jumpHops: Array<{ hop: number; status: "unverified" }>;
  observations: number;
  rekeys: number;
  observedAt: string;
}

export interface ReadinessExport {
  format: "sungrazer-ssh-crypto-readiness";
  version: 1;
  generatedAt: string;
  readOnly: true;
  localOpenSsh: {
    available: boolean;
    version: string | null;
    postQuantumKeyExchange: string[];
    postQuantumHostKeys: string[];
    keyExchangeCount: number;
    hostKeyCount: number;
  };
  counts: ReadinessCounts;
  devices: ReadinessExportDevice[];
  sessions: ReadinessExportSession[];
}

export interface ReadinessTracker {
  refresh(profiles: Profile[], capabilities: SshCapabilities | null): void;
  observe(
    sessionId: string,
    profileId: string | null,
    label: string,
    endpoint: Endpoint,
    cipher: SessionCipher,
  ): void;
  closeSession(sessionId: string): void;
  snapshot(query?: string, filter?: ReadinessStatusFilter): ReadinessSnapshot;
  export(query?: string, filter?: ReadinessStatusFilter): ReadinessExport;
  toCsv(query?: string, filter?: ReadinessStatusFilter): string;
  toJson(query?: string, filter?: ReadinessStatusFilter): string;
}

export interface MountedReadiness {
  refresh(profiles: Profile[], capabilities: SshCapabilities | null): void;
  observe(
    sessionId: string,
    profileId: string | null,
    label: string,
    endpoint: Endpoint,
    cipher: SessionCipher,
  ): void;
  closeSession(sessionId: string): void;
}

interface DeviceObservation {
  cipher: SessionCipher;
  readiness: CryptoReadiness;
  observedAt: number;
  endpointFingerprint: string;
  jumps: JumpHopStatus[];
  observations: number;
  rekeys: number;
  lastSessionId: string;
}

interface SessionRecord {
  sessionId: string;
  profileId: string | null;
  label: string;
  endpointFingerprint: string;
  jumps: JumpHopStatus[];
  cipher: SessionCipher;
  readiness: CryptoReadiness;
  observedAt: number;
  observations: number;
  rekeys: number;
}

interface Searchable<T> {
  row: T;
  searchText: string;
}

const DEFAULT_USER_AUTH_DETAIL =
  "User authentication: Not verified by this view. Transport details do not show how you authenticated to the server (password, public key, certificate or agent).";

const CSV_HEADER = [
  "Type",
  "Device",
  "Group",
  "Protocol",
  "State",
  "Key exchange",
  "Key exchange family",
  "Key exchange status",
  "Server authentication",
  "Server authentication family",
  "Server authentication status",
  "User authentication",
  "Jump hops",
  "Active sessions",
  "Observations",
  "Rekeys",
  "Last observed",
];

function cleanText(value: unknown, max: number = READINESS_LIMITS.text): string {
  const text = String(value ?? "")
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  if (text.length <= max) return text;
  return `${text.slice(0, Math.max(0, max - 1))}…`;
}

function isSupportedProtocol(value: unknown): value is "ssh" | "sftp" {
  return value === undefined || value === null || value === "" || value === "ssh" || value === "sftp";
}

function profileProtocol(profile: Profile): "ssh" | "sftp" {
  return profile.protocol === "sftp" ? "sftp" : "ssh";
}

function endpointFingerprint(endpoint: Partial<Endpoint> | null | undefined): string {
  const options = endpoint?.options;
  return JSON.stringify([
    String(endpoint?.host ?? "").trim(),
    String(endpoint?.username ?? "").trim(),
    endpoint?.port ?? null,
    String(options?.jumpHost ?? "").trim(),
    String(options?.identityFile ?? "").trim(),
    String(options?.certificateFile ?? "").trim(),
  ]);
}

export function jumpHopStatuses(jumpHost: string | null | undefined): JumpHopStatus[] {
  if (!jumpHost) return [];
  const hops = String(jumpHost)
    .split(",")
    .map((part) => part.trim())
    .filter(Boolean)
    .slice(0, READINESS_LIMITS.jumpHops);
  return hops.map((_, index) => ({
    hop: index + 1,
    status: "unverified" as const,
    label: "Unverified" as const,
  }));
}

function statusLabel(status: ComponentStatus): string {
  switch (status) {
    case "post-quantum":
      return "Post-quantum";
    case "classical":
      return "Classical";
    case "legacy":
      return "Legacy";
    default:
      return "Unverified";
  }
}

function componentView(wireName: string, component: ComponentReadiness): ReadinessComponentView {
  return {
    algorithm: cipherName(wireName),
    wireName,
    family: component.family,
    status: component.status,
    statusLabel: statusLabel(component.status),
    legacy: component.legacy,
    advisory: component.advisory ? { ...component.advisory } : null,
  };
}

function cipherView(cipher: SessionCipher): ReadinessCipherView {
  return {
    clientToServer: cipherName(cipher.clientToServer),
    serverToClient: cipherName(cipher.serverToClient),
    clientMac: cipherName(cipher.clientMac),
    serverMac: cipherName(cipher.serverMac),
  };
}

function userAuthView(detail?: string): UserAuthenticationView {
  return {
    status: "unverified",
    label: "Unverified",
    detail: detail || DEFAULT_USER_AUTH_DETAIL,
  };
}

function cloneCipher(cipher: SessionCipher): SessionCipher {
  return {
    clientToServer: String(cipher?.clientToServer ?? ""),
    serverToClient: String(cipher?.serverToClient ?? ""),
    clientMac: String(cipher?.clientMac ?? ""),
    serverMac: String(cipher?.serverMac ?? ""),
    kex: String(cipher?.kex ?? ""),
    hostKey: String(cipher?.hostKey ?? ""),
    weak: Boolean(cipher?.weak),
    postQuantum: Boolean(cipher?.postQuantum),
    postQuantumHostKey: Boolean(cipher?.postQuantumHostKey),
  };
}

function cloneJumps(jumps: readonly JumpHopStatus[]): JumpHopStatus[] {
  return jumps.map((hop) => ({ ...hop }));
}

function normalizeProfile(profile: Profile): Profile | null {
  if (!profile || typeof profile !== "object") return null;
  if (!isSupportedProtocol(profile.protocol)) return null;
  const id = cleanText(profile.id, 200);
  if (!id) return null;
  const name = cleanText(profile.name, READINESS_LIMITS.text) || id;
  const group = cleanText(profile.group, READINESS_LIMITS.text);
  return {
    id,
    name,
    group,
    protocol: profile.protocol === "sftp" ? "sftp" : "ssh",
    host: String(profile.host ?? "").trim(),
    username: String(profile.username ?? "").trim(),
    port: typeof profile.port === "number" && Number.isFinite(profile.port) ? profile.port : null,
    options: profile.options ? { ...profile.options } : undefined,
  };
}

function normalizeCapabilities(capabilities: SshCapabilities | null): SshCapabilities | null {
  if (!capabilities || typeof capabilities !== "object") return null;
  const names = (value: unknown): string[] => {
    if (!Array.isArray(value)) return [];
    const result: string[] = [];
    for (const item of value) {
      if (typeof item !== "string") continue;
      const name = cleanText(item, 120);
      if (name && !result.includes(name)) result.push(name);
      if (result.length >= 64) break;
    }
    return result;
  };
  return {
    version: cleanText(capabilities.version, 80),
    kex: names(capabilities.kex),
    hostKeyAlgorithms: names(capabilities.hostKeyAlgorithms),
    postQuantumKex: names(capabilities.postQuantumKex),
    postQuantumHostKeys: names(capabilities.postQuantumHostKeys),
  };
}

function buildLocalOpenSshSummary(capabilities: SshCapabilities | null): LocalOpenSshSummary {
  if (!capabilities) {
    return {
      available: false,
      version: null,
      postQuantumKeyExchange: [],
      postQuantumHostKeys: [],
      keyExchangeCount: 0,
      hostKeyCount: 0,
      text:
        "Local OpenSSH capabilities are unavailable in this environment: the browser preview cannot inspect the local client. Read-only view: it does not connect to any server or run a network probe.",
    };
  }
  const version = capabilities.version || null;
  const postQuantumKeyExchange = [...capabilities.postQuantumKex];
  const postQuantumHostKeys = [...capabilities.postQuantumHostKeys];
  const list = (values: string[], max = 4): string =>
    values.length <= max ? values.join(", ") : `${values.slice(0, max).join(", ")}, +${values.length - max} more`;
  const client = version ? `OpenSSH ${version}` : "OpenSSH client";
  const kexPart = postQuantumKeyExchange.length
    ? `offers post-quantum key exchange: ${list(postQuantumKeyExchange)}.`
    : "offers no post-quantum key exchange.";
  const hostPart = postQuantumHostKeys.length
    ? `Post-quantum host key algorithms offered: ${list(postQuantumHostKeys)}.`
    : "No post-quantum host key algorithms are offered.";
  return {
    available: true,
    version,
    postQuantumKeyExchange,
    postQuantumHostKeys,
    keyExchangeCount: capabilities.kex.length,
    hostKeyCount: capabilities.hostKeyAlgorithms.length,
    text:
      `Local ${client} ${kexPart} ${hostPart} This describes only the local client, not the destination server: ` +
      "the server decides what negotiates. Read-only view: it does not connect to any server or run a network probe.",
  };
}

function deviceAdvisories(
  keyExchange: ReadinessComponentView | null,
  serverAuthentication: ReadinessComponentView | null,
): string[] {
  const texts: string[] = [];
  for (const component of [keyExchange, serverAuthentication]) {
    const text = component?.advisory?.text;
    if (text && !texts.includes(text)) texts.push(text);
  }
  return texts;
}

function hasLegacy(row: { keyExchange: ReadinessComponentView | null; serverAuthentication: ReadinessComponentView | null }): boolean {
  return row.keyExchange?.status === "legacy" || row.serverAuthentication?.status === "legacy";
}

function hasUnverified(row: {
  state: string;
  keyExchange: ReadinessComponentView | null;
  serverAuthentication: ReadinessComponentView | null;
}): boolean {
  if (row.state === "unseen") return false;
  return row.keyExchange?.status === "unverified" || row.serverAuthentication?.status === "unverified";
}

function matchesFilter(
  row: {
    state: "unseen" | "observed" | "active";
    keyExchange: ReadinessComponentView | null;
    serverAuthentication: ReadinessComponentView | null;
  },
  filter: ReadinessStatusFilter,
): boolean {
  switch (filter) {
    case "all":
      return true;
    case "active":
      return row.state === "active";
    case "unseen":
      return row.state === "unseen";
    case "observed":
      return row.state === "observed" || row.state === "active";
    case "post-quantum":
      return row.keyExchange?.status === "post-quantum";
    case "classical":
      return row.keyExchange?.status === "classical" || row.serverAuthentication?.status === "classical";
    case "legacy":
      return row.keyExchange?.status === "legacy" || row.serverAuthentication?.status === "legacy";
    case "unverified":
      return (
        row.state === "unseen" ||
        row.keyExchange?.status === "unverified" ||
        row.serverAuthentication?.status === "unverified"
      );
  }
}

function matchesQuery(searchText: string, query: string): boolean {
  if (!query) return true;
  return query
    .split(/\s+/)
    .filter(Boolean)
    .every((token) => searchText.includes(token));
}

function isStatusFilter(value: unknown): value is ReadinessStatusFilter {
  return typeof value === "string" && (STATUS_FILTERS as readonly string[]).includes(value);
}

function buildDeviceRow(
  profile: Profile,
  observation: DeviceObservation | undefined,
  activeSessions: number,
): Searchable<ReadinessDeviceRow> {
  const keyExchange = observation ? componentView(observation.cipher.kex, observation.readiness.keyExchange) : null;
  const serverAuthentication = observation
    ? componentView(observation.cipher.hostKey, observation.readiness.serverAuthentication)
    : null;
  const state: ReadinessDeviceRow["state"] = !observation
    ? "unseen"
    : activeSessions > 0
      ? "active"
      : "observed";
  const jumps = jumpHopStatuses(profile.options?.jumpHost);
  const row: ReadinessDeviceRow = {
    id: profile.id,
    name: profile.name,
    group: profile.group,
    protocol: profileProtocol(profile),
    state,
    keyExchange,
    serverAuthentication,
    userAuthentication: userAuthView(observation?.readiness.userAuthentication.detail),
    jumps,
    activeSessions,
    observations: observation?.observations ?? 0,
    rekeys: observation?.rekeys ?? 0,
    lastObservedAt: observation?.observedAt ?? null,
    advisories: deviceAdvisories(keyExchange, serverAuthentication),
  };
  const searchText = [
    row.name,
    row.group,
    row.protocol,
    row.state,
    row.protocol === "sftp" ? "sftp" : "ssh",
    row.keyExchange?.algorithm,
    row.keyExchange?.wireName,
    row.keyExchange?.statusLabel,
    row.keyExchange?.family,
    row.serverAuthentication?.algorithm,
    row.serverAuthentication?.wireName,
    row.serverAuthentication?.statusLabel,
    row.serverAuthentication?.family,
    row.userAuthentication.label,
    row.jumps.length ? "jump unverified" : "direct",
    row.jumps.map((hop) => `hop ${hop.hop} ${hop.label}`).join(" "),
  ]
    .filter(Boolean)
    .join(" ")
    .toLowerCase();
  return { row, searchText };
}

function buildSessionRow(session: SessionRecord, profile: Profile | undefined): Searchable<ReadinessSessionRow> {
  const keyExchange = componentView(session.cipher.kex, session.readiness.keyExchange);
  const serverAuthentication = componentView(session.cipher.hostKey, session.readiness.serverAuthentication);
  const cipher = cipherView(session.cipher);
  const row: ReadinessSessionRow = {
    sessionId: session.sessionId,
    profileId: session.profileId,
    label: session.label,
    deviceName: profile?.name ?? null,
    group: profile?.group ?? "",
    protocol: profile ? profileProtocol(profile) : null,
    state: "active",
    keyExchange,
    serverAuthentication,
    userAuthentication: userAuthView(session.readiness.userAuthentication.detail),
    jumps: cloneJumps(session.jumps),
    cipher,
    observations: session.observations,
    rekeys: session.rekeys,
    observedAt: session.observedAt,
  };
  const searchText = [
    row.label,
    row.deviceName,
    row.group,
    row.protocol,
    row.state,
    row.keyExchange.algorithm,
    row.keyExchange.wireName,
    row.keyExchange.statusLabel,
    row.keyExchange.family,
    row.serverAuthentication.algorithm,
    row.serverAuthentication.wireName,
    row.serverAuthentication.statusLabel,
    row.serverAuthentication.family,
    row.userAuthentication.label,
    row.cipher.clientToServer,
    row.cipher.serverToClient,
    row.jumps.length ? "jump unverified" : "direct",
    row.jumps.map((hop) => `hop ${hop.hop} ${hop.label}`).join(" "),
  ]
    .filter(Boolean)
    .join(" ")
    .toLowerCase();
  return { row, searchText };
}

function compareText(left: string, right: string): number {
  return left.localeCompare(right, "en", { sensitivity: "base" });
}

function exportComponent(component: ReadinessComponentView | null): ReadinessExportComponent | null {
  if (!component) return null;
  return {
    algorithm: component.algorithm,
    wireName: component.wireName,
    family: component.family,
    status: component.status,
    advisory: component.advisory?.text ?? null,
  };
}

function exportJumpHops(jumps: readonly JumpHopStatus[]): Array<{ hop: number; status: "unverified" }> {
  return jumps.map((hop) => ({ hop: hop.hop, status: hop.status }));
}

function exportUserAuthentication(): { status: "unverified"; label: "Unverified" } {
  return { status: "unverified", label: "Unverified" };
}

function exportTimestamp(value: number | null): string | null {
  if (value === null || !Number.isFinite(value)) return null;
  return new Date(value).toISOString();
}

/** Apply the shared export row budget to devices first, then sessions. */
function exportRows(snapshot: ReadinessSnapshot): {
  devices: ReadinessDeviceRow[];
  sessions: ReadinessSessionRow[];
} {
  const max = READINESS_LIMITS.exportRows;
  const devices = snapshot.devices.slice(0, max);
  const sessions = snapshot.sessions.slice(0, Math.max(0, max - devices.length));
  return { devices, sessions };
}

/**
 * Build the privacy-safe export document. It carries only readiness findings,
 * device names/groups/protocols, counts, timestamps, and jump hop statuses:
 * never endpoints, addresses, usernames, jump host names, session labels,
 * descriptions, credential ids, or identity/certificate paths.
 */
function buildExport(
  snapshot: ReadinessSnapshot,
  generatedAt: number,
): ReadinessExport {
  const { devices, sessions } = exportRows(snapshot);
  return {
    format: "sungrazer-ssh-crypto-readiness",
    version: 1,
    generatedAt: new Date(generatedAt).toISOString(),
    readOnly: true,
    localOpenSsh: {
      available: snapshot.localOpenSsh.available,
      version: snapshot.localOpenSsh.version,
      postQuantumKeyExchange: [...snapshot.localOpenSsh.postQuantumKeyExchange],
      postQuantumHostKeys: [...snapshot.localOpenSsh.postQuantumHostKeys],
      keyExchangeCount: snapshot.localOpenSsh.keyExchangeCount,
      hostKeyCount: snapshot.localOpenSsh.hostKeyCount,
    },
    counts: { ...snapshot.counts },
    devices: devices.map((row) => ({
      name: row.name,
      group: row.group,
      protocol: row.protocol,
      state: row.state,
      keyExchange: exportComponent(row.keyExchange),
      serverAuthentication: exportComponent(row.serverAuthentication),
      userAuthentication: exportUserAuthentication(),
      jumpHops: exportJumpHops(row.jumps),
      activeSessions: row.activeSessions,
      observations: row.observations,
      rekeys: row.rekeys,
      lastObservedAt: exportTimestamp(row.lastObservedAt),
    })),
    sessions: sessions.map((row) => ({
      device: row.deviceName ?? "Unsaved session",
      group: row.group,
      protocol: row.protocol,
      keyExchange: exportComponent(row.keyExchange)!,
      serverAuthentication: exportComponent(row.serverAuthentication)!,
      userAuthentication: exportUserAuthentication(),
      cipher: { ...row.cipher },
      jumpHops: exportJumpHops(row.jumps),
      observations: row.observations,
      rekeys: row.rekeys,
      observedAt: new Date(row.observedAt).toISOString(),
    })),
  };
}

/** Prepare one CSV cell, neutralising spreadsheet formula prefixes. */
export function csvCell(value: string): string {
  const text = String(value ?? "");
  const dangerous = /^[\s\u0000-\u001f]*[=+\-@]/.test(text) || /^[\t\r\n]/.test(text);
  const safe = dangerous ? `'${text}` : text;
  if (/[",\r\n]/.test(safe)) return `"${safe.replace(/"/g, '""')}"`;
  return safe;
}

function jumpCsv(jumps: readonly JumpHopStatus[]): string {
  return jumps.length ? jumps.map((hop) => `Hop ${hop.hop}: ${hop.label}`).join("; ") : "Direct";
}

function stateLabel(state: ReadinessDeviceRow["state"]): string {
  switch (state) {
    case "active":
      return "Active";
    case "observed":
      return "Observed";
    default:
      return "Unseen";
  }
}

function buildCsv(snapshot: ReadinessSnapshot): string {
  const { devices, sessions } = exportRows(snapshot);
  const lines: string[] = [CSV_HEADER.map(csvCell).join(",")];
  for (const row of devices) {
    lines.push(
      [
        "Device",
        row.name,
        row.group,
        row.protocol,
        stateLabel(row.state),
        row.keyExchange?.algorithm ?? "Not observed",
        row.keyExchange?.family ?? "",
        row.keyExchange?.statusLabel ?? "Not observed",
        row.serverAuthentication?.algorithm ?? "Not observed",
        row.serverAuthentication?.family ?? "",
        row.serverAuthentication?.statusLabel ?? "Not observed",
        row.userAuthentication.label,
        jumpCsv(row.jumps),
        String(row.activeSessions),
        String(row.observations),
        String(row.rekeys),
        exportTimestamp(row.lastObservedAt) ?? "",
      ]
        .map((cell) => csvCell(cell))
        .join(","),
    );
  }
  for (const row of sessions) {
    lines.push(
      [
        "Session",
        row.deviceName ?? "Unsaved session",
        row.group,
        row.protocol ?? "",
        "Active",
        row.keyExchange.algorithm,
        row.keyExchange.family,
        row.keyExchange.statusLabel,
        row.serverAuthentication.algorithm,
        row.serverAuthentication.family,
        row.serverAuthentication.statusLabel,
        row.userAuthentication.label,
        jumpCsv(row.jumps),
        "",
        String(row.observations),
        String(row.rekeys),
        exportTimestamp(row.observedAt) ?? "",
      ]
        .map((cell) => csvCell(cell))
        .join(","),
    );
  }
  return `${lines.join("\n")}\n`;
}

/** Create the in-memory readiness tracker (no network, no persistence). */
export function createReadinessTracker(): ReadinessTracker {
  let savedProfiles: Profile[] = [];
  let savedById = new Map<string, Profile>();
  let localCapabilities: SshCapabilities | null = null;
  const deviceObservations = new Map<string, DeviceObservation>();
  const sessions = new Map<string, SessionRecord>();

  function evictSessions(): void {
    while (sessions.size > READINESS_LIMITS.sessions) {
      const oldest = sessions.keys().next().value as string | undefined;
      if (oldest === undefined) break;
      sessions.delete(oldest);
    }
  }

  function evictDeviceObservations(): void {
    while (deviceObservations.size > READINESS_LIMITS.deviceObservations) {
      const oldest = deviceObservations.keys().next().value as string | undefined;
      if (oldest === undefined) break;
      deviceObservations.delete(oldest);
    }
  }

  function refresh(profiles: Profile[], capabilities: SshCapabilities | null): void {
    const nextById = new Map<string, Profile>();
    const source = Array.isArray(profiles) ? profiles : [];
    for (const candidate of source) {
      const normalized = normalizeProfile(candidate);
      if (!normalized) continue;
      if (nextById.has(normalized.id)) nextById.delete(normalized.id);
      nextById.set(normalized.id, normalized);
    }
    savedProfiles = [...nextById.values()];
    savedById = nextById;
    localCapabilities = normalizeCapabilities(capabilities);
    for (const [id, observation] of [...deviceObservations]) {
      const profile = savedById.get(id);
      if (!profile || observation.endpointFingerprint !== endpointFingerprint(profile)) {
        deviceObservations.delete(id);
      }
    }
  }

  function observe(
    sessionId: string,
    profileId: string | null,
    label: string,
    endpoint: Endpoint,
    cipher: SessionCipher,
  ): void {
    const id = cleanText(sessionId, 200);
    if (!id) return;
    const pid = profileId === null || profileId === undefined ? null : cleanText(profileId, 200) || null;
    const now = Date.now();
    const safeLabel = cleanText(label, READINESS_LIMITS.text);
    const fingerprint = endpointFingerprint(endpoint);
    const jumps = jumpHopStatuses(endpoint?.options?.jumpHost);
    const safeCipher = cloneCipher(cipher);
    const readiness = assessCrypto(safeCipher.kex, safeCipher.hostKey);
    const previous = sessions.get(id);
    const isRekey = previous !== undefined;
    sessions.delete(id);
    const record: SessionRecord = {
      sessionId: id,
      profileId: pid,
      label: safeLabel,
      endpointFingerprint: fingerprint,
      jumps,
      cipher: safeCipher,
      readiness,
      observedAt: now,
      observations: (previous?.observations ?? 0) + 1,
      rekeys: (previous?.rekeys ?? 0) + (isRekey ? 1 : 0),
    };
    sessions.set(id, record);
    evictSessions();

    if (pid) {
      const priorDevice = deviceObservations.get(pid);
      const rekeyForDevice = isRekey && previous?.profileId === pid;
      deviceObservations.delete(pid);
      deviceObservations.set(pid, {
        cipher: safeCipher,
        readiness,
        observedAt: now,
        endpointFingerprint: fingerprint,
        jumps,
        observations: (priorDevice?.observations ?? 0) + 1,
        rekeys: (priorDevice?.rekeys ?? 0) + (rekeyForDevice ? 1 : 0),
        lastSessionId: id,
      });
      evictDeviceObservations();
    }
  }

  function closeSession(sessionId: string): void {
    const id = cleanText(sessionId, 200);
    if (!id) return;
    sessions.delete(id);
  }

  function snapshot(query = "", filter: ReadinessStatusFilter = "all"): ReadinessSnapshot {
    const normalizedQuery = cleanText(query, 200).toLowerCase();
    const normalizedFilter = isStatusFilter(filter) ? filter : "all";
    const activeByProfile = new Map<string, number>();
    for (const session of sessions.values()) {
      if (!session.profileId) continue;
      activeByProfile.set(session.profileId, (activeByProfile.get(session.profileId) ?? 0) + 1);
    }

    const allDevices: Searchable<ReadinessDeviceRow>[] = savedProfiles.map((profile) => {
      const stored = deviceObservations.get(profile.id);
      const valid = stored && stored.endpointFingerprint === endpointFingerprint(profile) ? stored : undefined;
      return buildDeviceRow(profile, valid, activeByProfile.get(profile.id) ?? 0);
    });
    allDevices.sort(
      (left, right) =>
        compareText(left.row.name, right.row.name) ||
        compareText(left.row.group, right.row.group) ||
        left.row.id.localeCompare(right.row.id),
    );

    const allSessions: Searchable<ReadinessSessionRow>[] = [...sessions.values()]
      .map((session) => buildSessionRow(session, savedById.get(session.profileId ?? "")))
      .sort(
        (left, right) =>
          right.row.observedAt - left.row.observedAt ||
          left.row.sessionId.localeCompare(right.row.sessionId),
      );

    const allDeviceRows = allDevices.map((entry) => entry.row);
    const observedDevices = allDeviceRows.filter((row) => row.lastObservedAt !== null).length;
    const counts: ReadinessCounts = {
      savedDevices: allDeviceRows.length,
      observedDevices,
      unseenDevices: allDeviceRows.length - observedDevices,
      activeSessions: sessions.size,
      legacyDevices: allDeviceRows.filter((row) => hasLegacy(row)).length,
      unverifiedDevices: allDeviceRows.filter((row) => hasUnverified(row)).length,
    };

    const devices = allDevices
      .filter(
        (entry) =>
          matchesQuery(entry.searchText, normalizedQuery) &&
          matchesFilter(entry.row, normalizedFilter),
      )
      .map((entry) => entry.row);
    const sessionRows = allSessions
      .filter(
        (entry) =>
          matchesQuery(entry.searchText, normalizedQuery) &&
          matchesFilter(entry.row, normalizedFilter),
      )
      .map((entry) => entry.row);

    return {
      devices,
      sessions: sessionRows,
      counts,
      localOpenSsh: buildLocalOpenSshSummary(localCapabilities),
      query: normalizedQuery,
      filter: normalizedFilter,
    };
  }

  return {
    refresh,
    observe,
    closeSession,
    snapshot,
    export(query = "", filter: ReadinessStatusFilter = "all"): ReadinessExport {
      return buildExport(snapshot(query, filter), Date.now());
    },
    toCsv(query = "", filter: ReadinessStatusFilter = "all"): string {
      return buildCsv(snapshot(query, filter));
    },
    toJson(query = "", filter: ReadinessStatusFilter = "all"): string {
      return JSON.stringify(buildExport(snapshot(query, filter), Date.now()), null, 2);
    },
  };
}

/* -------------------------------------------------------------------------- */
/* DOM rendering                                                              */
/* -------------------------------------------------------------------------- */

function element<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className = "",
  text = "",
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text) node.textContent = text;
  return node;
}

function timeElement(timestamp: number): HTMLTimeElement {
  const time = element("time");
  const iso = new Date(timestamp).toISOString();
  time.setAttribute("datetime", iso);
  time.title = iso;
  time.textContent = new Date(timestamp).toLocaleString();
  return time;
}

function countLabel(count: number, singular: string, plural: string): string {
  return `${count} ${count === 1 ? singular : plural}`;
}

function observationsLabel(observations: number, rekeys: number): string {
  return `${countLabel(observations, "observation", "observations")} · ${countLabel(rekeys, "rekey", "rekeys")}`;
}

function componentCell(component: ReadinessComponentView | null): HTMLTableCellElement {
  const cell = element("td", "readiness-component-cell");
  if (!component) {
    const empty = element("span", "readiness-badge", "Not observed");
    empty.setAttribute("data-status", "unseen");
    cell.append(empty);
    return cell;
  }
  const algorithm = element("span", "readiness-algorithm", component.algorithm);
  const badge = element("span", "readiness-badge", component.statusLabel);
  badge.setAttribute("data-status", component.status);
  badge.title = [component.family, component.advisory?.text].filter(Boolean).join(" — ");
  cell.append(algorithm, badge);
  if (component.advisory) {
    const advisory = element("small", "readiness-advisory", component.advisory.text);
    cell.append(advisory);
  }
  return cell;
}

function userAuthCell(view: UserAuthenticationView): HTMLTableCellElement {
  const cell = element("td", "readiness-user-auth-cell");
  const badge = element("span", "readiness-badge", view.label);
  badge.setAttribute("data-status", "unverified");
  badge.title = view.detail;
  badge.setAttribute("aria-label", `${view.label}. ${view.detail}`);
  cell.append(badge);
  return cell;
}

function jumpCell(jumps: readonly JumpHopStatus[]): HTMLTableCellElement {
  const cell = element("td", "readiness-jump-cell");
  if (!jumps.length) {
    cell.append(element("span", "readiness-muted", "Direct"));
    return cell;
  }
  const list = element("div", "readiness-jumps");
  for (const hop of jumps) {
    const line = element("span", "readiness-jump", `Hop ${hop.hop}: ${hop.label}`);
    line.title = "OpenSSH reports the final destination only; jump host algorithms are not verified.";
    list.append(line);
  }
  cell.append(list);
  return cell;
}

function cipherLabel(cipher: ReadinessCipherView): string {
  if (cipher.clientToServer === cipher.serverToClient) return cipher.clientToServer;
  return `${cipher.clientToServer} → ${cipher.serverToClient}`;
}

function downloadText(filename: string, mime: string, text: string): boolean {
  if (
    typeof document === "undefined" ||
    typeof URL === "undefined" ||
    typeof URL.createObjectURL !== "function" ||
    typeof Blob === "undefined"
  ) {
    return false;
  }
  const url = URL.createObjectURL(new Blob([text], { type: mime }));
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.rel = "noopener";
  anchor.click();
  const revoke = URL.revokeObjectURL;
  if (typeof revoke === "function") {
    setTimeout(() => {
      try {
        revoke.call(URL, url);
      } catch {
        // The object URL is already gone; nothing to revoke.
      }
    }, 1000);
  }
  return true;
}

/**
 * Mount the cryptographic readiness dashboard into the modal's root element.
 * It only reads saved devices and observations reported by open sessions; it
 * never opens a connection, probes a host, or verifies user authentication.
 */
export function mountReadiness(root: HTMLElement): MountedReadiness {
  const tracker = createReadinessTracker();
  root.className = "readiness-dashboard";

  const notice = element(
    "p",
    "readiness-notice",
    "Read-only: uses saved SSH and SFTP devices and sessions already open in this window. It never connects to a server, runs a network probe, or verifies user authentication.",
  );
  const stats = element("div", "readiness-stats");
  stats.setAttribute("role", "group");
  stats.setAttribute("aria-label", "Readiness summary");

  const opensshSection = element("section", "readiness-openssh");
  opensshSection.setAttribute("aria-labelledby", "readiness-openssh-heading");
  const opensshHeading = element("h3", "readiness-section-title", "Local OpenSSH client");
  opensshHeading.id = "readiness-openssh-heading";
  const opensshBody = element("div", "readiness-openssh-body");
  opensshSection.append(opensshHeading, opensshBody);

  const toolbar = element("div", "readiness-toolbar");
  toolbar.setAttribute("role", "group");
  toolbar.setAttribute("aria-label", "Filter and export readiness entries");
  const filterField = element("label", "readiness-filter-field");
  filterField.append("Filter");
  const searchInput = element("input", "readiness-search");
  searchInput.type = "search";
  searchInput.placeholder = "Name, group, algorithm, status…";
  searchInput.setAttribute("aria-label", "Filter devices and sessions");
  filterField.append(searchInput);

  const statusField = element("label", "readiness-status-field");
  statusField.append("Status");
  const statusSelect = element("select", "readiness-status-select");
  statusSelect.setAttribute("aria-label", "Filter by readiness status");
  const filterOptions: Array<[ReadinessStatusFilter, string]> = [
    ["all", "All statuses"],
    ["active", "Active session"],
    ["unseen", "Unseen"],
    ["observed", "Observed"],
    ["post-quantum", "Post-quantum key exchange"],
    ["classical", "Classical"],
    ["legacy", "Legacy warning"],
    ["unverified", "Unverified"],
  ];
  for (const [value, label] of filterOptions) {
    const option = element("option", "", label);
    option.value = value;
    statusSelect.append(option);
  }
  statusSelect.value = "all";
  statusField.append(statusSelect);

  const actions = element("div", "readiness-actions");
  const exportCsvButton = element("button", "button small secondary", "Export CSV");
  exportCsvButton.type = "button";
  const exportJsonButton = element("button", "button small secondary", "Export JSON");
  exportJsonButton.type = "button";
  actions.append(exportCsvButton, exportJsonButton);
  toolbar.append(filterField, statusField, actions);

  const filterCount = element("p", "readiness-filter-count");
  filterCount.setAttribute("aria-live", "polite");
  const exportStatus = element("p", "readiness-status");
  exportStatus.setAttribute("role", "status");
  exportStatus.setAttribute("aria-live", "polite");

  const devicesSection = element("section", "readiness-devices");
  devicesSection.setAttribute("aria-labelledby", "readiness-devices-heading");
  const devicesHeading = element("h3", "readiness-section-title", "Saved SSH and SFTP devices");
  devicesHeading.id = "readiness-devices-heading";
  const devicesBody = element("div", "readiness-devices-body");
  devicesSection.append(devicesHeading, devicesBody);

  const sessionsSection = element("section", "readiness-sessions");
  sessionsSection.setAttribute("aria-labelledby", "readiness-sessions-heading");
  const sessionsHeading = element("h3", "readiness-section-title", "Active sessions");
  sessionsHeading.id = "readiness-sessions-heading";
  const sessionsBody = element("div", "readiness-sessions-body");
  sessionsSection.append(sessionsHeading, sessionsBody);

  const footnote = element(
    "p",
    "readiness-footnote",
    "Jump hosts are not inspected: OpenSSH reports the final destination's algorithms only, so every configured jump hop is shown as Unverified. Key exchange and server authentication are reported separately; user authentication is always Unverified by this view.",
  );

  root.replaceChildren(
    notice,
    stats,
    opensshSection,
    toolbar,
    filterCount,
    exportStatus,
    devicesSection,
    sessionsSection,
    footnote,
  );

  let query = "";
  let statusFilter: ReadinessStatusFilter = "all";

  function renderStats(counts: ReadinessCounts): void {
    stats.replaceChildren();
    const cards: Array<[string, number]> = [
      ["Saved devices", counts.savedDevices],
      ["Observed", counts.observedDevices],
      ["Unseen", counts.unseenDevices],
      ["Active sessions", counts.activeSessions],
      ["Legacy warnings", counts.legacyDevices],
    ];
    for (const [label, value] of cards) {
      const card = element("div", "readiness-stat");
      const valueNode = element("strong", "readiness-stat-value", String(value));
      const labelNode = element("span", "readiness-stat-label", label);
      card.append(valueNode, labelNode);
      stats.append(card);
    }
  }

  function renderOpenSsh(summary: LocalOpenSshSummary): void {
    opensshBody.replaceChildren();
    if (summary.available) {
      const head = element("div", "readiness-openssh-head");
      head.append(element("span", "readiness-openssh-version", summary.version ? `OpenSSH ${summary.version}` : "OpenSSH"));
      const kexBadge = element(
        "span",
        "readiness-badge",
        summary.postQuantumKeyExchange.length
          ? `${summary.postQuantumKeyExchange.length} PQ key exchange`
          : "No PQ key exchange",
      );
      kexBadge.setAttribute("data-status", summary.postQuantumKeyExchange.length ? "post-quantum" : "unverified");
      const hostBadge = element(
        "span",
        "readiness-badge",
        summary.postQuantumHostKeys.length
          ? `${summary.postQuantumHostKeys.length} PQ host key`
          : "No PQ host key",
      );
      hostBadge.setAttribute("data-status", summary.postQuantumHostKeys.length ? "post-quantum" : "unverified");
      head.append(kexBadge, hostBadge);
      opensshBody.append(head);
    }
    opensshBody.append(element("p", "readiness-openssh-text", summary.text));
  }

  function emptyRow(colSpan: number, message: string): HTMLTableRowElement {
    const row = element("tr", "readiness-empty-row");
    const cell = element("td", "readiness-empty", message);
    cell.setAttribute("colspan", String(colSpan));
    row.append(cell);
    return row;
  }

  function renderDevices(snapshot: ReadinessSnapshot): void {
    devicesBody.replaceChildren();
    const wrap = element("div", "readiness-table-wrap");
    const table = element("table", "readiness-table");
    const caption = element("caption", "readiness-caption", "Saved SSH and SFTP devices");
    const thead = element("thead");
    const headerRow = element("tr");
    const columns = [
      "Device",
      "Key exchange",
      "Server authentication",
      "User authentication",
      "Jump hops",
      "Active sessions",
      "Observations / rekeys",
      "Latest observation",
    ];
    for (const label of columns) {
      const th = element("th", "", label);
      th.setAttribute("scope", "col");
      headerRow.append(th);
    }
    thead.append(headerRow);
    const tbody = element("tbody");
    if (!snapshot.devices.length) {
      const message =
        snapshot.counts.savedDevices === 0
          ? "No saved SSH or SFTP devices. Add a device to see readiness here."
          : "No saved devices match this filter.";
      tbody.append(emptyRow(columns.length, message));
    } else {
      for (const row of snapshot.devices) {
        const tr = element("tr", "readiness-device-row");
        tr.setAttribute("data-device-id", row.id);
        tr.setAttribute("data-state", row.state);

        const deviceCell = element("td", "readiness-device-cell");
        const name = element("strong", "readiness-device-name", row.name);
        const meta = element(
          "span",
          "readiness-device-meta",
          [row.protocol.toUpperCase(), row.group].filter(Boolean).join(" · "),
        );
        const stateBadge = element("span", "readiness-badge", stateLabel(row.state));
        stateBadge.setAttribute("data-status", row.state);
        deviceCell.append(name, meta, stateBadge);

        const sessionsCell = element("td", "readiness-sessions-count", String(row.activeSessions));
        const countsCell = element("td", "readiness-observation-counts", observationsLabel(row.observations, row.rekeys));
        const latestCell = element("td", "readiness-latest");
        if (row.lastObservedAt === null) {
          latestCell.append(element("span", "readiness-muted", "Never observed"));
        } else {
          latestCell.append(timeElement(row.lastObservedAt));
        }
        tr.append(
          deviceCell,
          componentCell(row.keyExchange),
          componentCell(row.serverAuthentication),
          userAuthCell(row.userAuthentication),
          jumpCell(row.jumps),
          sessionsCell,
          countsCell,
          latestCell,
        );
        tbody.append(tr);
      }
    }
    table.append(caption, thead, tbody);
    wrap.append(table);
    devicesBody.append(wrap);
  }

  function renderSessions(snapshot: ReadinessSnapshot): void {
    sessionsBody.replaceChildren();
    const wrap = element("div", "readiness-table-wrap");
    const table = element("table", "readiness-table");
    const caption = element("caption", "readiness-caption", "Active SSH and SFTP sessions");
    const thead = element("thead");
    const headerRow = element("tr");
    const columns = [
      "Session",
      "Cipher",
      "Key exchange",
      "Server authentication",
      "User authentication",
      "Jump hops",
      "Observed",
    ];
    for (const label of columns) {
      const th = element("th", "", label);
      th.setAttribute("scope", "col");
      headerRow.append(th);
    }
    thead.append(headerRow);
    const tbody = element("tbody");
    if (!snapshot.sessions.length) {
      const message =
        snapshot.counts.activeSessions === 0
          ? "No active SSH or SFTP sessions observed in this window."
          : "No active sessions match this filter.";
      tbody.append(emptyRow(columns.length, message));
    } else {
      for (const row of snapshot.sessions) {
        const tr = element("tr", "readiness-session-row");
        tr.setAttribute("data-session-id", row.sessionId);
        tr.setAttribute("data-state", "active");

        const sessionCell = element("td", "readiness-session-cell");
        const label = element("strong", "readiness-session-label", row.label || "Session");
        const binding = element(
          "span",
          "readiness-session-binding",
          row.deviceName
            ? `Saved device: ${row.deviceName}`
            : "Unsaved session",
        );
        sessionCell.append(label, binding);

        const cipherCell = element("td", "readiness-cipher-cell", cipherLabel(row.cipher));
        cipherCell.title = [
          `Client to server: ${row.cipher.clientToServer}`,
          `Server to client: ${row.cipher.serverToClient}`,
          `Client MAC: ${row.cipher.clientMac}`,
          `Server MAC: ${row.cipher.serverMac}`,
        ].join("\n");

        const observedCell = element("td", "readiness-observed-cell");
        observedCell.append(
          timeElement(row.observedAt),
          element("span", "readiness-observation-counts", observationsLabel(row.observations, row.rekeys)),
        );

        tr.append(
          sessionCell,
          cipherCell,
          componentCell(row.keyExchange),
          componentCell(row.serverAuthentication),
          userAuthCell(row.userAuthentication),
          jumpCell(row.jumps),
          observedCell,
        );
        tbody.append(tr);
      }
    }
    table.append(caption, thead, tbody);
    wrap.append(table);
    sessionsBody.append(wrap);
  }

  function render(): void {
    const snapshot = tracker.snapshot(query, statusFilter);
    renderStats(snapshot.counts);
    renderOpenSsh(snapshot.localOpenSsh);
    renderDevices(snapshot);
    renderSessions(snapshot);
    filterCount.textContent =
      `Showing ${countLabel(snapshot.devices.length, "device", "devices")} of ` +
      `${countLabel(snapshot.counts.savedDevices, "saved device", "saved devices")} and ` +
      `${countLabel(snapshot.sessions.length, "active session", "active sessions")} of ` +
      `${snapshot.counts.activeSessions}.`;
    const shown = snapshot.devices.length + snapshot.sessions.length;
    exportCsvButton.disabled = shown === 0;
    exportJsonButton.disabled = shown === 0;
  }

  function exportFile(kind: "csv" | "json"): void {
    try {
      const filename =
        kind === "csv"
          ? "sungrazer-ssh-crypto-readiness.csv"
          : "sungrazer-ssh-crypto-readiness.json";
      const content = kind === "csv" ? tracker.toCsv(query, statusFilter) : tracker.toJson(query, statusFilter);
      const mime =
        kind === "csv" ? "text/csv;charset=utf-8" : "application/json;charset=utf-8";
      if (downloadText(filename, mime, content)) {
        exportStatus.textContent = `Exported ${filename}.`;
      } else {
        exportStatus.textContent = "Export is not available in this environment.";
      }
    } catch (reason) {
      exportStatus.textContent = `Export failed: ${reason instanceof Error ? reason.message : String(reason)}`;
    }
  }

  searchInput.addEventListener("input", () => {
    query = searchInput.value;
    render();
  });
  statusSelect.addEventListener("change", () => {
    statusFilter = isStatusFilter(statusSelect.value) ? statusSelect.value : "all";
    render();
  });
  exportCsvButton.addEventListener("click", () => exportFile("csv"));
  exportJsonButton.addEventListener("click", () => exportFile("json"));

  render();

  return {
    refresh(profiles: Profile[], capabilities: SshCapabilities | null): void {
      tracker.refresh(profiles, capabilities);
      render();
    },
    observe(
      sessionId: string,
      profileId: string | null,
      label: string,
      endpoint: Endpoint,
      cipher: SessionCipher,
    ): void {
      tracker.observe(sessionId, profileId, label, endpoint, cipher);
      render();
    },
    closeSession(sessionId: string): void {
      tracker.closeSession(sessionId);
      render();
    },
  };
}
