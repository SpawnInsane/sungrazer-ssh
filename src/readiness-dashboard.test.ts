import { afterEach, describe, expect, it, vi } from "vitest";
import {
  READINESS_LIMITS,
  createReadinessTracker,
  csvCell,
  jumpHopStatuses,
  mountReadiness,
} from "./readiness-dashboard";
import type { Endpoint, Profile, SessionCipher, SshCapabilities, SshOptions } from "./desktop";

const EXT = String.fromCharCode(64) + "openssh.com";
const NOW = 1_700_000_000_000;

function sshOptions(overrides: Partial<SshOptions> = {}): SshOptions {
  return {
    identityFile: "",
    certificateFile: "",
    jumpHost: "",
    keyExchange: "default",
    keepAlive: null,
    socksPort: null,
    compression: false,
    forwardAgent: false,
    forwardX11: false,
    ...overrides,
  };
}

function profile(id: string, overrides: Partial<Profile> = {}): Profile {
  return {
    id,
    name: id,
    group: "",
    host: "10.20.30.40",
    username: "alice",
    port: null,
    protocol: "ssh",
    ...overrides,
  };
}

function endpointFor(target: Profile, overrides: Partial<Endpoint> = {}): Endpoint {
  return {
    host: target.host,
    username: target.username,
    port: target.port,
    options: target.options,
    ...overrides,
  };
}

function cipher(overrides: Partial<SessionCipher> = {}): SessionCipher {
  return {
    clientToServer: `chacha20-poly1305${EXT}`,
    serverToClient: `chacha20-poly1305${EXT}`,
    clientMac: "<implicit>",
    serverMac: "<implicit>",
    kex: "mlkem768x25519-sha256",
    hostKey: "ssh-ed25519",
    weak: false,
    postQuantum: true,
    postQuantumHostKey: false,
    ...overrides,
  };
}

function capabilities(overrides: Partial<SshCapabilities> = {}): SshCapabilities {
  return {
    version: "9.9p1",
    kex: ["mlkem768x25519-sha256", "curve25519-sha256"],
    hostKeyAlgorithms: ["ssh-mldsa44-ed25519", "ssh-ed25519"],
    postQuantumKex: ["mlkem768x25519-sha256", "sntrup761x25519-sha512"],
    postQuantumHostKeys: ["ssh-mldsa44-ed25519"],
    ...overrides,
  };
}

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("jump hop statuses", () => {
  it("lists each explicit jump hop as unverified without exposing the jump host", () => {
    expect(jumpHopStatuses(undefined)).toEqual([]);
    expect(jumpHopStatuses("  ")).toEqual([]);
    expect(jumpHopStatuses("bastion.example")).toEqual([
      { hop: 1, status: "unverified", label: "Unverified" },
    ]);
    expect(jumpHopStatuses("bastion.internal, core@10.1.1.1:2222")).toEqual([
      { hop: 1, status: "unverified", label: "Unverified" },
      { hop: 2, status: "unverified", label: "Unverified" },
    ]);
    expect(JSON.stringify(jumpHopStatuses("bastion.internal"))).not.toContain("bastion");
  });

  it("bounds a very long jump chain", () => {
    const many = Array.from({ length: READINESS_LIMITS.jumpHops + 4 }, (_, index) => `hop${index}`).join(",");
    expect(jumpHopStatuses(many)).toHaveLength(READINESS_LIMITS.jumpHops);
    expect(jumpHopStatuses(many).every((hop) => hop.status === "unverified")).toBe(true);
  });
});

describe("saved devices, sessions, and latest observations", () => {
  it("lists saved SSH and SFTP devices including unseen ones and excludes other transports", () => {
    const tracker = createReadinessTracker();
    const devices = [
      profile("zeta", { name: "Zeta", protocol: "ssh" }),
      profile("nas", { name: "NAS", group: "Storage", protocol: "sftp" }),
      profile("shell", { name: "Local shell", protocol: "local", host: "" }),
      profile("telnet", { name: "Old telnet", protocol: "telnet" }),
      profile("raw", { name: "Console", protocol: "raw" }),
    ];
    tracker.refresh(devices, null);
    const snapshot = tracker.snapshot();
    expect(snapshot.devices.map((row) => row.name)).toEqual(["NAS", "Zeta"]);
    expect(snapshot.devices.map((row) => row.protocol)).toEqual(["sftp", "ssh"]);
    for (const row of snapshot.devices) {
      expect(row.state).toBe("unseen");
      expect(row.keyExchange).toBeNull();
      expect(row.serverAuthentication).toBeNull();
      expect(row.userAuthentication.status).toBe("unverified");
      expect(row.userAuthentication.label).toBe("Unverified");
      expect(row.activeSessions).toBe(0);
      expect(row.observations).toBe(0);
      expect(row.rekeys).toBe(0);
      expect(row.lastObservedAt).toBeNull();
      expect(row.jumps).toEqual([]);
    }
    expect(snapshot.counts).toMatchObject({
      savedDevices: 2,
      observedDevices: 0,
      unseenDevices: 2,
      activeSessions: 0,
      legacyDevices: 0,
      unverifiedDevices: 0,
    });
  });

  it("keeps the latest observation by device id with timestamp, counts, rekeys, and separate findings", () => {
    let now = NOW;
    vi.spyOn(Date, "now").mockImplementation(() => now);
    const tracker = createReadinessTracker();
    const edge = profile("edge", { name: "Edge", options: sshOptions({ jumpHost: "bastion.internal, hop2.internal" }) });
    tracker.refresh([edge], null);
    tracker.observe("s1", "edge", "edge tab", endpointFor(edge), cipher());

    let snapshot = tracker.snapshot();
    let row = snapshot.devices[0];
    expect(row.state).toBe("active");
    expect(row.activeSessions).toBe(1);
    expect(row.observations).toBe(1);
    expect(row.rekeys).toBe(0);
    expect(row.lastObservedAt).toBe(NOW);
    expect(row.keyExchange?.algorithm).toBe("ML-KEM-768/X25519-SHA2-256");
    expect(row.keyExchange?.wireName).toBe("mlkem768x25519-sha256");
    expect(row.keyExchange?.status).toBe("post-quantum");
    expect(row.keyExchange?.statusLabel).toBe("Post-quantum");
    expect(row.serverAuthentication?.algorithm).toBe("SSH-ED25519");
    expect(row.serverAuthentication?.status).toBe("classical");
    expect(row.serverAuthentication?.advisory?.kind).toBe("nist-deprecation");
    expect(row.userAuthentication.status).toBe("unverified");
    expect(row.jumps).toHaveLength(2);
    expect(row.jumps.every((hop) => hop.status === "unverified")).toBe(true);
    expect(row.advisories.length).toBeGreaterThan(0);
    expect(snapshot.counts).toMatchObject({
      savedDevices: 1,
      observedDevices: 1,
      unseenDevices: 0,
      activeSessions: 1,
    });

    expect(snapshot.sessions).toHaveLength(1);
    const session = snapshot.sessions[0];
    expect(session.sessionId).toBe("s1");
    expect(session.profileId).toBe("edge");
    expect(session.label).toBe("edge tab");
    expect(session.deviceName).toBe("Edge");
    expect(session.protocol).toBe("ssh");
    expect(session.cipher).toEqual({
      clientToServer: "ChaCha20-Poly1305",
      serverToClient: "ChaCha20-Poly1305",
      clientMac: "AEAD",
      serverMac: "AEAD",
    });
    expect(session.jumps).toHaveLength(2);
    expect(session.userAuthentication.status).toBe("unverified");

    now += 5_000;
    const second = cipher({
      kex: "curve25519-sha256",
      hostKey: "ssh-rsa",
      clientToServer: "aes256-ctr",
      serverToClient: "aes256-ctr",
      clientMac: "hmac-sha2-256",
      serverMac: "hmac-sha2-256",
      postQuantum: false,
      weak: false,
    });
    tracker.observe("s2", "edge", "edge second tab", endpointFor(edge), second);
    snapshot = tracker.snapshot();
    row = snapshot.devices[0];
    expect(row.activeSessions).toBe(2);
    expect(row.observations).toBe(2);
    expect(row.rekeys).toBe(0);
    expect(row.lastObservedAt).toBe(NOW + 5_000);
    expect(row.keyExchange?.algorithm).toBe("Curve25519-SHA2-256");
    expect(row.keyExchange?.status).toBe("classical");
    expect(row.serverAuthentication?.status).toBe("legacy");
    expect(row.serverAuthentication?.legacy).toBe(true);

    now += 5_000;
    tracker.observe("s1", "edge", "edge tab", endpointFor(edge), cipher({ kex: "mlkem768nistp256-sha256" }));
    snapshot = tracker.snapshot();
    row = snapshot.devices[0];
    expect(row.activeSessions).toBe(2);
    expect(row.observations).toBe(3);
    expect(row.rekeys).toBe(1);
    expect(row.lastObservedAt).toBe(NOW + 10_000);
    expect(row.keyExchange?.algorithm).toBe("ML-KEM-768/P-256-SHA2-256");
    const s1 = snapshot.sessions.find((item) => item.sessionId === "s1")!;
    expect(s1.observations).toBe(2);
    expect(s1.rekeys).toBe(1);

    tracker.closeSession("s1");
    snapshot = tracker.snapshot();
    expect(snapshot.sessions.map((item) => item.sessionId)).toEqual(["s2"]);
    row = snapshot.devices[0];
    expect(row.state).toBe("active");
    expect(row.activeSessions).toBe(1);
    expect(row.observations).toBe(3);

    tracker.closeSession("s2");
    snapshot = tracker.snapshot();
    expect(snapshot.sessions).toEqual([]);
    row = snapshot.devices[0];
    expect(row.state).toBe("observed");
    expect(row.activeSessions).toBe(0);
    expect(row.lastObservedAt).toBe(NOW + 10_000);
    expect(snapshot.counts.activeSessions).toBe(0);
    expect(() => tracker.closeSession("missing")).not.toThrow();
  });

  it("shows unsaved sessions without adding a saved device row", () => {
    const tracker = createReadinessTracker();
    tracker.refresh([profile("edge", { name: "Edge" })], null);
    tracker.observe(
      "one-off",
      null,
      "alice@10.99.0.1",
      { host: "10.99.0.1", username: "alice", port: 22 },
      cipher(),
    );
    let snapshot = tracker.snapshot();
    expect(snapshot.devices.map((row) => row.state)).toEqual(["unseen"]);
    expect(snapshot.sessions).toHaveLength(1);
    expect(snapshot.sessions[0].profileId).toBeNull();
    expect(snapshot.sessions[0].deviceName).toBeNull();
    expect(snapshot.sessions[0].label).toBe("alice@10.99.0.1");
    expect(snapshot.counts.activeSessions).toBe(1);

    tracker.closeSession("one-off");
    snapshot = tracker.snapshot();
    expect(snapshot.sessions).toEqual([]);
    expect(snapshot.counts.activeSessions).toBe(0);
  });

  it("clears stale observations when a device is removed or its destination changes, but keeps cosmetic updates", () => {
    vi.spyOn(Date, "now").mockReturnValue(NOW);
    const tracker = createReadinessTracker();
    const edge = profile("edge", { name: "Edge" });
    const nas = profile("nas", { name: "NAS", protocol: "sftp" });
    tracker.refresh([edge, nas], null);
    tracker.observe("s1", "edge", "edge tab", endpointFor(edge), cipher());

    const renamed = profile("edge", { name: "Edge renamed", group: "Core", host: edge.host, username: edge.username, port: edge.port });
    tracker.refresh([renamed, nas], null);
    let row = tracker.snapshot().devices.find((item) => item.id === "edge")!;
    expect(row.name).toBe("Edge renamed");
    expect(row.state).toBe("active");
    expect(row.lastObservedAt).toBe(NOW);

    const moved = profile("edge", { name: "Edge renamed", host: "10.20.30.99" });
    tracker.refresh([moved, nas], null);
    row = tracker.snapshot().devices.find((item) => item.id === "edge")!;
    expect(row.state).toBe("unseen");
    expect(row.lastObservedAt).toBeNull();
    expect(row.observations).toBe(0);
    expect(row.keyExchange).toBeNull();

    tracker.closeSession("s1");
    tracker.observe("s2", "edge", "moved tab", endpointFor(moved), cipher());
    tracker.refresh([nas], null);
    const snapshot = tracker.snapshot();
    expect(snapshot.devices.map((item) => item.id)).toEqual(["nas"]);
    expect(snapshot.sessions.map((item) => item.sessionId)).toEqual(["s2"]);
    expect(snapshot.sessions[0].deviceName).toBeNull();

    tracker.refresh([moved, nas], null);
    row = tracker.snapshot().devices.find((item) => item.id === "edge")!;
    expect(row.state).toBe("unseen");
    expect(row.lastObservedAt).toBeNull();
  });

  it("keeps active sessions bounded by evicting the oldest observations", () => {
    const tracker = createReadinessTracker();
    const edge = profile("edge", { name: "Edge" });
    tracker.refresh([edge], null);
    const total = READINESS_LIMITS.sessions + 5;
    for (let index = 0; index < total; index += 1) {
      tracker.observe(`s${index}`, "edge", `tab ${index}`, endpointFor(edge), cipher());
    }
    const snapshot = tracker.snapshot();
    expect(snapshot.sessions).toHaveLength(READINESS_LIMITS.sessions);
    expect(snapshot.sessions.some((session) => session.sessionId === "s0")).toBe(false);
    expect(snapshot.sessions.some((session) => session.sessionId === `s${total - 1}`)).toBe(true);
    expect(snapshot.counts.activeSessions).toBe(READINESS_LIMITS.sessions);
    expect(snapshot.devices[0].activeSessions).toBe(READINESS_LIMITS.sessions);
  });

  it("summarizes the local OpenSSH client without opening a connection", () => {
    const tracker = createReadinessTracker();
    tracker.refresh([], capabilities());
    let summary = tracker.snapshot().localOpenSsh;
    expect(summary.available).toBe(true);
    expect(summary.version).toBe("9.9p1");
    expect(summary.postQuantumKeyExchange).toEqual(["mlkem768x25519-sha256", "sntrup761x25519-sha512"]);
    expect(summary.postQuantumHostKeys).toEqual(["ssh-mldsa44-ed25519"]);
    expect(summary.keyExchangeCount).toBe(2);
    expect(summary.hostKeyCount).toBe(2);
    expect(summary.text).toContain("OpenSSH 9.9p1");
    expect(summary.text).toContain("mlkem768x25519-sha256");
    expect(summary.text).toContain("ssh-mldsa44-ed25519");
    expect(summary.text).toMatch(/local/i);
    expect(summary.text).toMatch(/destination/i);
    expect(summary.text).toMatch(/does not connect|read-only|no network/i);

    tracker.refresh([], null);
    summary = tracker.snapshot().localOpenSsh;
    expect(summary.available).toBe(false);
    expect(summary.version).toBeNull();
    expect(summary.postQuantumKeyExchange).toEqual([]);
    expect(summary.text).toMatch(/unavailable|cannot inspect/i);
  });

  it("reports classical and unknown readiness separately and flags legacy warnings", () => {
    const tracker = createReadinessTracker();
    const edge = profile("edge", { name: "Edge" });
    tracker.refresh([edge], null);
    tracker.observe(
      "classical",
      "edge",
      "tab",
      endpointFor(edge),
      cipher({ kex: "ecdh-sha2-nistp384", hostKey: "ecdsa-sha2-nistp256", postQuantum: false }),
    );
    let row = tracker.snapshot().devices[0];
    expect(row.keyExchange?.status).toBe("classical");
    expect(row.keyExchange?.advisory?.kind).toBe("migration");
    expect(row.serverAuthentication?.advisory?.kind).toBe("nist-deprecation");
    expect(tracker.snapshot().counts.legacyDevices).toBe(0);

    tracker.observe(
      "legacy",
      "edge",
      "tab",
      endpointFor(edge),
      cipher({ kex: "diffie-hellman-group14-sha1", hostKey: "ssh-rsa", postQuantum: false }),
    );
    row = tracker.snapshot().devices[0];
    expect(row.keyExchange?.status).toBe("legacy");
    expect(row.serverAuthentication?.status).toBe("legacy");
    expect(tracker.snapshot().counts.legacyDevices).toBe(1);

    tracker.observe(
      "unknown",
      "edge",
      "tab",
      endpointFor(edge),
      cipher({ kex: "future-kex", hostKey: "future-hostkey", postQuantum: false }),
    );
    row = tracker.snapshot().devices[0];
    expect(row.keyExchange?.status).toBe("unverified");
    expect(row.keyExchange?.advisory).toBeNull();
    expect(row.serverAuthentication?.status).toBe("unverified");
    expect(tracker.snapshot().counts.unverifiedDevices).toBe(1);
  });
});

describe("filtering", () => {
  function setup() {
    const tracker = createReadinessTracker();
    const alpha = profile("alpha", { name: "Alpha edge", group: "Lab" });
    const beta = profile("beta", { name: "Beta NAS", group: "Storage", protocol: "sftp" });
    const gamma = profile("gamma", { name: "Gamma core", group: "Lab" });
    tracker.refresh([alpha, beta, gamma], null);
    tracker.observe("a1", "alpha", "alpha tab", endpointFor(alpha), cipher());
    tracker.observe(
      "g1",
      "gamma",
      "gamma tab",
      endpointFor(gamma),
      cipher({ kex: "diffie-hellman-group14-sha1", hostKey: "ssh-rsa", postQuantum: false }),
    );
    return tracker;
  }

  it("filters devices and sessions by text across names, groups, protocols, algorithms, and statuses", () => {
    const tracker = setup();
    expect(tracker.snapshot("storage").devices.map((row) => row.id)).toEqual(["beta"]);
    expect(tracker.snapshot("MLKEM").devices.map((row) => row.id)).toEqual(["alpha"]);
    expect(tracker.snapshot("sftp").devices.map((row) => row.id)).toEqual(["beta"]);
    expect(tracker.snapshot("lab").devices.map((row) => row.id)).toEqual(["alpha", "gamma"]);
    expect(tracker.snapshot("gamma tab").sessions.map((row) => row.sessionId)).toEqual(["g1"]);
    expect(tracker.snapshot("alpha", "legacy").devices).toEqual([]);
    expect(tracker.snapshot("").counts.savedDevices).toBe(3);
  });

  it("filters by status including unseen, active, legacy, post-quantum, and unverified", () => {
    const tracker = setup();
    expect(tracker.snapshot("", "unseen").devices.map((row) => row.id)).toEqual(["beta"]);
    expect(tracker.snapshot("", "active").devices.map((row) => row.id)).toEqual(["alpha", "gamma"]);
    expect(tracker.snapshot("", "active").sessions.map((row) => row.sessionId)).toEqual(["a1", "g1"]);
    expect(tracker.snapshot("", "observed").devices.map((row) => row.id)).toEqual(["alpha", "gamma"]);
    expect(tracker.snapshot("", "legacy").devices.map((row) => row.id)).toEqual(["gamma"]);
    expect(tracker.snapshot("", "legacy").sessions.map((row) => row.sessionId)).toEqual(["g1"]);
    expect(tracker.snapshot("", "post-quantum").devices.map((row) => row.id)).toEqual(["alpha"]);
    expect(tracker.snapshot("", "classical").devices.map((row) => row.id)).toEqual(["alpha"]);
    expect(tracker.snapshot("", "unverified").devices.map((row) => row.id)).toEqual(["beta"]);
    expect(tracker.snapshot("", "unseen").sessions).toEqual([]);
  });
});

describe("CSV and JSON exports", () => {
  function setup() {
    const tracker = createReadinessTracker();
    vi.spyOn(Date, "now").mockReturnValue(NOW);
    const dangerous = profile("danger", {
      name: "=SUM(1,2)",
      group: "+cmd",
      host: "10.20.30.40",
      username: "alice",
      port: 2222,
      protocol: "ssh",
      description: "secret-token-123",
      credentialId: "cred-secret",
      options: sshOptions({
        jumpHost: "bastion.internal,hop2.internal",
        identityFile: "/home/alice/.ssh/id_ed25519",
        certificateFile: "/home/alice/.ssh/id_ed25519-cert.pub",
      }),
    });
    const unseen = profile("unseen", { name: "Unseen device", group: "Storage", protocol: "sftp" });
    tracker.refresh([dangerous, unseen], capabilities());
    tracker.observe(
      "session-danger",
      "danger",
      "alice@10.20.30.40",
      endpointFor(dangerous),
      cipher({ kex: "mlkem768x25519-sha256", hostKey: "ssh-rsa", postQuantum: true }),
    );
    return tracker;
  }

  it("guards CSV formula injection and escapes CSV syntax", () => {
    expect(csvCell("edge-1")).toBe("edge-1");
    expect(csvCell("=SUM(1,2)")).toBe("\"'=SUM(1,2)\"");
    expect(csvCell("+cmd")).toBe("'+cmd");
    expect(csvCell("-cmd")).toBe("'-cmd");
    expect(csvCell("@cmd")).toBe("'@cmd");
    expect(csvCell("\t=cmd")).toBe("'\t=cmd");
    expect(csvCell(" =cmd")).toBe("' =cmd");
    expect(csvCell("a\"b")).toBe('"a""b"');
    expect(csvCell("a,b")).toBe('"a,b"');
    expect(csvCell("a\nb")).toBe('"a\nb"');
  });

  it("bounds CSV export rows using the shared export budget", () => {
    const tracker = createReadinessTracker();
    const bulk = Array.from({ length: READINESS_LIMITS.exportRows + 5 }, (_, index) =>
      profile(`bulk-${index}`, { name: `Bulk ${index}`, group: "Bulk" }),
    );
    tracker.refresh(bulk, capabilities());
    tracker.observe("s1", "bulk-0", "tab one", endpointFor(bulk[0]), cipher());
    tracker.observe("s2", "bulk-1", "tab two", endpointFor(bulk[1]), cipher());
    const csv = tracker.toCsv();
    const lines = csv.trimEnd().split("\n");
    expect(lines).toHaveLength(READINESS_LIMITS.exportRows + 1);
    expect(lines.some((line) => line.startsWith("Session,"))).toBe(false);
  });

  it("exports the filtered dashboard as CSV without secrets, addresses, usernames, jump hosts, or session labels", () => {
    const tracker = setup();
    const csv = tracker.toCsv();
    expect(csv.split("\n")[0]).toBe(
      "Type,Device,Group,Protocol,State,Key exchange,Key exchange family,Key exchange status,Server authentication,Server authentication family,Server authentication status,User authentication,Jump hops,Active sessions,Observations,Rekeys,Last observed",
    );
    expect(csv).toContain("\"'=SUM(1,2)\"");
    expect(csv).toContain("'+cmd");
    expect(csv).toContain("Hop 1: Unverified; Hop 2: Unverified");
    expect(csv).toContain("Unseen device");
    expect(csv).toContain("Unverified");
    expect(csv).toContain(new Date(NOW).toISOString());
    expect(csv).toContain("Session");
    for (const forbidden of [
      "10.20.30.40",
      "alice",
      "bastion.internal",
      "hop2.internal",
      "secret-token-123",
      "cred-secret",
      "id_ed25519",
      "alice@10.20.30.40",
    ]) {
      expect(csv, forbidden).not.toContain(forbidden);
    }
    const filtered = tracker.toCsv("storage");
    expect(filtered).toContain("Unseen device");
    expect(filtered).not.toContain("=SUM");
  });

  it("exports structured JSON with readiness findings, counts, local OpenSSH summary, and no private fields", () => {
    const tracker = setup();
    const text = tracker.toJson();
    const exported = JSON.parse(text);
    expect(exported.format).toBe("sungrazer-ssh-crypto-readiness");
    expect(exported.version).toBe(1);
    expect(exported.readOnly).toBe(true);
    expect(exported.generatedAt).toBe(new Date(NOW).toISOString());
    expect(exported.localOpenSsh.version).toBe("9.9p1");
    expect(exported.localOpenSsh.postQuantumKeyExchange).toEqual([
      "mlkem768x25519-sha256",
      "sntrup761x25519-sha512",
    ]);
    expect(exported.counts).toMatchObject({ savedDevices: 2, observedDevices: 1, unseenDevices: 1, activeSessions: 1 });
    expect(exported.devices).toHaveLength(2);
    const danger = exported.devices.find((row: { name: string }) => row.name === "=SUM(1,2)");
    expect(danger.state).toBe("active");
    expect(danger.keyExchange).toMatchObject({
      algorithm: "ML-KEM-768/X25519-SHA2-256",
      family: "ML-KEM",
      status: "post-quantum",
    });
    expect(danger.serverAuthentication).toMatchObject({
      algorithm: "SSH-RSA",
      family: "legacy",
      status: "legacy",
    });
    expect(danger.userAuthentication).toEqual({ status: "unverified", label: "Unverified" });
    expect(danger.jumpHops).toEqual([
      { hop: 1, status: "unverified" },
      { hop: 2, status: "unverified" },
    ]);
    expect(danger.activeSessions).toBe(1);
    expect(danger.observations).toBe(1);
    expect(danger.rekeys).toBe(0);
    expect(danger.lastObservedAt).toBe(new Date(NOW).toISOString());
    const unseen = exported.devices.find((row: { name: string }) => row.name === "Unseen device");
    expect(unseen.keyExchange).toBeNull();
    expect(unseen.serverAuthentication).toBeNull();
    expect(unseen.userAuthentication.status).toBe("unverified");
    expect(unseen.lastObservedAt).toBeNull();

    expect(exported.sessions).toHaveLength(1);
    const session = exported.sessions[0];
    expect(session.device).toBe("=SUM(1,2)");
    expect(session.group).toBe("+cmd");
    expect(session.protocol).toBe("ssh");
    expect(session.userAuthentication.status).toBe("unverified");
    expect(session.cipher).toMatchObject({ clientToServer: "ChaCha20-Poly1305" });
    expect(session.jumpHops).toEqual([
      { hop: 1, status: "unverified" },
      { hop: 2, status: "unverified" },
    ]);
    expect(session.observedAt).toBe(new Date(NOW).toISOString());
    expect(Object.keys(session)).not.toContain("label");
    expect(Object.keys(session)).not.toContain("endpoint");
    for (const forbidden of [
      "10.20.30.40",
      "alice",
      "bastion.internal",
      "hop2.internal",
      "secret-token-123",
      "cred-secret",
      "id_ed25519",
      "alice@10.20.30.40",
    ]) {
      expect(text, forbidden).not.toContain(forbidden);
    }
    const filtered = JSON.parse(tracker.toJson("storage"));
    expect(filtered.devices.map((row: { name: string }) => row.name)).toEqual(["Unseen device"]);
    expect(filtered.sessions).toEqual([]);
  });
});

class FakeElement {
  tagName: string;
  children: Array<FakeElement | string> = [];
  attributes = new Map<string, string>();
  listeners = new Map<string, Array<(event: unknown) => unknown>>();
  textContent = "";
  className = "";
  type = "";
  value = "";
  disabled = false;
  href = "";
  download = "";
  title = "";
  clickCount = 0;

  constructor(tag: string) {
    this.tagName = tag.toUpperCase();
  }

  setAttribute(name: string, value: string): void {
    this.attributes.set(name, String(value));
  }

  getAttribute(name: string): string | null {
    return this.attributes.get(name) ?? null;
  }

  addEventListener(type: string, listener: (event: unknown) => unknown): void {
    const list = this.listeners.get(type) ?? [];
    list.push(listener);
    this.listeners.set(type, list);
  }

  dispatch(type: string, event: unknown = {}): void {
    for (const listener of this.listeners.get(type) ?? []) listener(event);
  }

  append(...nodes: Array<FakeElement | string>): void {
    this.children.push(...nodes);
  }

  replaceChildren(...nodes: Array<FakeElement | string>): void {
    this.children = [...nodes];
  }

  click(): void {
    this.clickCount += 1;
    this.dispatch("click");
  }

  focus(): void {}
}

function textOf(node: FakeElement | string): string {
  if (typeof node === "string") return node;
  return [node.textContent, ...node.children.map(textOf)].filter(Boolean).join(" ");
}

function findAll(root: FakeElement, predicate: (node: FakeElement) => boolean): FakeElement[] {
  const matches: FakeElement[] = [];
  const visit = (node: FakeElement) => {
    if (predicate(node)) matches.push(node);
    for (const child of node.children) if (typeof child !== "string") visit(child);
  };
  visit(root);
  return matches;
}

function installFakeDom() {
  const created: FakeElement[] = [];
  const blobs: Blob[] = [];
  const createObjectURL = vi.fn((blob: Blob) => {
    blobs.push(blob);
    return `blob:mock-${blobs.length}`;
  });
  const revokeObjectURL = vi.fn();
  vi.stubGlobal("URL", { createObjectURL, revokeObjectURL });
  vi.stubGlobal("document", {
    createElement: (tag: string) => {
      const node = new FakeElement(tag);
      created.push(node);
      return node;
    },
  });
  const root = new FakeElement("div");
  return { root, created, blobs, createObjectURL, revokeObjectURL };
}

describe("mounted readiness dashboard", () => {
  it("renders an accessible, filtered, read-only dashboard and reacts to observations and removal", async () => {
    vi.spyOn(Date, "now").mockReturnValue(NOW);
    const dom = installFakeDom();
    const mounted = mountReadiness(dom.root as unknown as HTMLElement);
    const edge = profile("edge", { name: "Edge", group: "Lab" });
    const nas = profile("nas", { name: "NAS", group: "Storage", protocol: "sftp" });
    mounted.refresh([edge, nas], capabilities());

    let text = textOf(dom.root);
    expect(text).toContain("Read-only");
    expect(text).toContain("Local OpenSSH client");
    expect(text).toContain("OpenSSH 9.9p1");
    expect(text).toContain("Edge");
    expect(text).toContain("NAS");
    expect(text).toContain("Unseen");
    expect(text).toContain("Unverified");
    expect(text).toContain("No active SSH or SFTP sessions observed");

    const search = findAll(dom.root, (node) => node.tagName === "INPUT" && node.type === "search")[0];
    expect(search).toBeTruthy();
    expect(search.getAttribute("aria-label")).toMatch(/filter/i);
    const exportCsv = findAll(dom.root, (node) => node.tagName === "BUTTON" && /Export CSV/i.test(textOf(node)))[0];
    const exportJson = findAll(dom.root, (node) => node.tagName === "BUTTON" && /Export JSON/i.test(textOf(node)))[0];
    expect(exportCsv.type).toBe("button");
    expect(exportJson.type).toBe("button");
    const headers = findAll(dom.root, (node) => node.tagName === "TH");
    expect(headers.length).toBeGreaterThan(0);
    expect(headers.every((header) => header.getAttribute("scope") === "col")).toBe(true);
    const captions = findAll(dom.root, (node) => node.tagName === "CAPTION");
    expect(captions.length).toBeGreaterThan(0);
    const live = findAll(dom.root, (node) => node.getAttribute("role") === "status");
    expect(live.length).toBeGreaterThan(0);
    expect(live.some((node) => node.getAttribute("aria-live") === "polite")).toBe(true);

    mounted.observe("s1", "edge", "edge tab", endpointFor(edge), cipher());
    text = textOf(dom.root);
    expect(text).toContain("Active sessions");
    expect(text).toContain("edge tab");
    expect(text).toContain("ML-KEM-768/X25519-SHA2-256");
    expect(text).toContain("1 observation");

    search.value = "storage";
    search.dispatch("input");
    text = textOf(dom.root);
    expect(text).toContain("NAS");
    expect(findAll(dom.root, (node) => node.className.includes("readiness-device-row"))).toHaveLength(1);
    search.value = "";
    search.dispatch("input");

    exportCsv.dispatch("click");
    expect(dom.createObjectURL).toHaveBeenCalledTimes(1);
    const csv = await dom.blobs[0].text();
    expect(csv).toContain("Edge");
    expect(csv).not.toContain("10.20.30.40");
    expect(textOf(dom.root)).toContain("Exported");

    exportJson.dispatch("click");
    expect(dom.createObjectURL).toHaveBeenCalledTimes(2);
    const json = JSON.parse(await dom.blobs[1].text());
    expect(json.format).toBe("sungrazer-ssh-crypto-readiness");
    expect(json.sessions[0].device).toBe("Edge");

    mounted.closeSession("s1");
    text = textOf(dom.root);
    expect(text).not.toContain("edge tab");
    expect(text).toContain("No active SSH or SFTP sessions observed");

    mounted.refresh([nas], capabilities());
    text = textOf(dom.root);
    expect(text).not.toContain("Edge");
    expect(text).not.toContain("ML-KEM-768/X25519-SHA2-256");
  });

  it("renders unavailable local OpenSSH state and empty saved-device guidance", () => {
    const dom = installFakeDom();
    const mounted = mountReadiness(dom.root as unknown as HTMLElement);
    mounted.refresh([], null);
    const text = textOf(dom.root);
    expect(text).toMatch(/Local OpenSSH.*unavailable|cannot inspect/i);
    expect(text).toContain("No saved SSH or SFTP devices");
    expect(text).toContain("No active SSH or SFTP sessions observed");
  });
});
