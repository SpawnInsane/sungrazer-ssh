import { describe, expect, it } from "vitest";
import { cipherName, describeCipher, describeKeyExchange } from "./session-cipher";
import type { SessionCipher, SshCapabilities } from "./desktop";

const EXT = String.fromCharCode(64) + "openssh.com";

function negotiated(overrides: Partial<SessionCipher> = {}): SessionCipher {
  return {
    clientToServer: `chacha20-poly1305${EXT}`,
    serverToClient: `chacha20-poly1305${EXT}`,
    clientMac: "<implicit>",
    serverMac: "<implicit>",
    kex: "mlkem768x25519-sha256",
    hostKey: "ssh-ed25519",
    weak: false,
    postQuantum: false,
    postQuantumHostKey: false,
    ...overrides,
  };
}

describe("cipher names", () => {
  it("drops the OpenSSH extension suffix and names the parts", () => {
    expect(cipherName(`chacha20-poly1305${EXT}`)).toBe("ChaCha20-Poly1305");
    expect(cipherName(`aes256-gcm${EXT}`)).toBe("AES-256-GCM");
    expect(cipherName("aes256-ctr")).toBe("AES-256-CTR");
    expect(cipherName("3des-cbc")).toBe("3DES-CBC");
  });

  it("describes an AEAD without a separate MAC", () => {
    expect(cipherName("<implicit>")).toBe("AEAD");
  });

  it("keeps unknown names readable", () => {
    expect(cipherName("experimental-xyz")).toBe("EXPERIMENTAL-XYZ");
    expect(cipherName("")).toBe("Unknown");
  });
});

describe("status bar encryption summary", () => {
  it("waits for OpenSSH before naming an SSH cipher", () => {
    expect(describeCipher("ssh", null)).toBeNull();
  });

  it("names the key-exchange SHA when the cipher authenticates itself", () => {
    const summary = describeCipher("ssh", negotiated({ postQuantum: true }));
    expect(summary).not.toBeNull();
    expect(summary!.label).toBe("SHA2-256");
    expect(summary!.state).toBe("secure");
    expect(summary!.postQuantum).toBe(true);
    expect(summary!.detail).toContain("Encryption: ChaCha20-Poly1305");
    expect(summary!.detail).toContain("Authentication: Poly1305 inside the cipher");
    expect(summary!.detail).toContain("Key exchange: ML-KEM-768/X25519-SHA2-256 (post-quantum hybrid)");
    expect(summary!.detail).toContain("Server authentication: SSH-ED25519 (classical)");
    expect(summary!.detail).toContain("User authentication: Unverified");
    expect(summary!.detail).toContain("NIST deprecation advisory");
    expect(summary!.detail).not.toContain("PQ Safe");
  });

  it("keeps key exchange separate from server authentication", () => {
    const summary = describeCipher(
      "ssh",
      negotiated({
        kex: "mlkem768x25519-sha256",
        hostKey: "ssh-rsa",
        postQuantum: true,
      }),
    );
    expect(summary!.postQuantum).toBe(true);
    expect(summary!.detail).toContain("Key exchange: ML-KEM-768/X25519-SHA2-256 (post-quantum hybrid)");
    expect(summary!.detail).toContain("Server authentication: SSH-RSA (legacy, weak)");
    expect(summary!.state).toBe("weak");
  });

  it("reports user authentication as unverified independently of a post-quantum transport", () => {
    const summary = describeCipher(
      "ssh",
      negotiated({
        kex: "mlkem768x25519-sha256",
        hostKey: "ssh-mldsa44-ed25519",
        postQuantum: true,
        postQuantumHostKey: true,
      }),
    );
    expect(summary!.detail).toContain("Server authentication: SSH-ML-DSA-44-ED25519 (post-quantum)");
    expect(summary!.detail).toContain("User authentication: Unverified");
    expect(summary!.detail).not.toContain("PQ Safe");
  });

  it("flags a legacy host key even when the cipher itself is not marked weak", () => {
    const summary = describeCipher(
      "ssh",
      negotiated({ hostKey: "ssh-dss", weak: false }),
    );
    expect(summary!.state).toBe("weak");
    expect(summary!.detail).toContain("Server authentication: SSH-DSS (legacy, weak)");
  });

  it("flags legacy key exchange algorithms such as group14-sha1", () => {
    const summary = describeCipher(
      "ssh",
      negotiated({ kex: "diffie-hellman-group14-sha1", weak: false }),
    );
    expect(summary!.state).toBe("weak");
    expect(summary!.detail).toContain("Key exchange: DIFFIE-HELLMAN-GROUP14-SHA1 (legacy, weak)");
    expect(summary!.detail).not.toContain("post-quantum hybrid");
  });

  it("keeps standalone P-384 classical with migration guidance instead of deprecation", () => {
    const summary = describeCipher(
      "ssh",
      negotiated({ kex: "ecdh-sha2-nistp384", hostKey: "ecdsa-sha2-nistp384", weak: false }),
    );
    expect(summary!.detail).toContain("Key exchange: ECDH-SHA2-NISTP384 (classical)");
    expect(summary!.detail).toContain("Server authentication: ECDSA-SHA2-NISTP384 (classical)");
    expect(summary!.detail).toContain("Plan a migration to a post-quantum or hybrid algorithm");
    expect(summary!.detail).not.toContain("NIST deprecation advisory");
    expect(summary!.detail).not.toMatch(/\b20\d\d\b/);
  });

  it("marks unknown algorithms as unverified instead of secure or classical", () => {
    const summary = describeCipher(
      "ssh",
      negotiated({ kex: "future-kex", hostKey: "future-hostkey" }),
    );
    expect(summary!.detail).toContain("Key exchange: FUTURE-KEX (unverified)");
    expect(summary!.detail).toContain("Server authentication: FUTURE-HOSTKEY (unverified)");
    expect(summary!.state).toBe("unverified");
  });

  it("names a MAC digest and spells out both cipher directions on hover", () => {
    const summary = describeCipher(
      "sftp",
      negotiated({
        clientToServer: "aes256-ctr",
        serverToClient: "aes128-ctr",
        clientMac: "hmac-sha2-256",
        serverMac: "hmac-sha2-256",
        postQuantum: false,
      }),
    );
    expect(summary!.label).toBe("SHA2-256");
    expect(summary!.state).toBe("secure");
    expect(summary!.detail).toContain(
      "Encryption: AES-256-CTR client to server, AES-128-CTR server to client",
    );
    expect(summary!.detail).toContain("Authentication: SHA2-256");
  });

  it("still names the AEAD authenticator in the tooltip", () => {
    const summary = describeCipher(
      "ssh",
      negotiated({
        clientToServer: "aes256-gcm",
        serverToClient: "aes256-gcm",
        kex: "ecdh-sha2-nistp384",
        postQuantum: false,
      }),
    );
    expect(summary!.label).toBe("SHA2-384");
    expect(summary!.detail).toContain("Encryption: AES-256-GCM");
    expect(summary!.detail).toContain("Authentication: GHASH inside the cipher");
  });

  it("shows SHA2-256 for a ChaCha20 session negotiated with curve25519-sha256", () => {
    const summary = describeCipher(
      "ssh",
      negotiated({ kex: "curve25519-sha256", hostKey: "ssh-ed25519" }),
    );
    expect(summary!.label).toBe("SHA2-256");
    expect(summary!.detail).toContain("Encryption: ChaCha20-Poly1305");
    expect(summary!.detail).toContain("Key exchange: Curve25519-SHA2-256");
  });

  it("reads a SHA-512 key exchange", () => {
    const summary = describeCipher(
      "ssh",
      negotiated({ kex: "sntrup761x25519-sha512" }),
    );
    expect(summary!.label).toBe("SHA2-512");
  });

  it("marks a legacy session as weak instead of secure", () => {
    const summary = describeCipher(
      "ssh",
      negotiated({
        clientToServer: "aes256-cbc",
        serverToClient: "aes256-cbc",
        clientMac: "hmac-sha1",
        serverMac: "hmac-sha1",
        weak: true,
        postQuantum: false,
      }),
    );
    expect(summary!.state).toBe("weak");
    expect(summary!.label).toBe("SHA1");
    expect(summary!.detail).toContain("Encryption: AES-256-CBC");
  });

  it("names a post-quantum host key and a classical key exchange separately", () => {
    const summary = describeCipher(
      "ssh",
      negotiated({
        kex: "curve25519-sha256",
        hostKey: "ssh-mldsa44-ed25519",
        postQuantum: false,
        postQuantumHostKey: true,
      }),
    );
    expect(summary!.label).toBe("SHA2-256");
    expect(summary!.detail).toContain("Key exchange: Curve25519-SHA2-256 (classical)");
    expect(summary!.detail).not.toContain("post-quantum hybrid");
    expect(summary!.detail).toContain("Server authentication: SSH-ML-DSA-44-ED25519 (post-quantum)");
  });

  it("says plainly that the plain-text transports are not encrypted", () => {
    for (const kind of ["telnet", "raw", "serial"] as const) {
      const summary = describeCipher(kind, null);
      expect(summary).not.toBeNull();
      expect(summary!.label).toBe("Unencrypted");
      expect(summary!.state).toBe("none");
    }
  });

  it("reports nothing for a local shell, which has no network transport", () => {
    expect(describeCipher("local", null)).toBeNull();
  });
});

function capabilities(overrides: Partial<SshCapabilities> = {}): SshCapabilities {
  return {
    version: "10.6p1",
    kex: ["mlkem768x25519-sha256", "curve25519-sha256"],
    hostKeyAlgorithms: ["ssh-mldsa44-ed25519", "ssh-ed25519"],
    postQuantumKex: ["mlkem768x25519-sha256"],
    postQuantumHostKeys: ["ssh-mldsa44-ed25519"],
    ...overrides,
  };
}

describe("key exchange hint", () => {
  it("names the post-quantum methods the client supports", () => {
    const hint = describeKeyExchange(capabilities());
    expect(hint.offered).toBe(true);
    expect(hint.text).toContain("OpenSSH 10.6p1 supports mlkem768x25519-sha256");
    expect(hint.text).toMatch(/not .*destination|not definitive/i);
    expect(hint.text).toMatch(/override/i);
  });

  it("explains how to enable post-quantum key exchange on an older client and still allows a destination override", () => {
    const hint = describeKeyExchange(capabilities({ version: "9.5p2", postQuantumKex: [], postQuantumHostKeys: [] }));
    expect(hint.offered).toBe(false);
    expect(hint.text).toContain("OpenSSH 9.5p2 offers no post-quantum key exchange");
    expect(hint.text).toContain("9.9");
    expect(hint.text).toMatch(/override/i);
  });

  it("reports that the browser build cannot inspect OpenSSH", () => {
    const hint = describeKeyExchange(null);
    expect(hint.offered).toBe(false);
    expect(hint.text).toContain("desktop app");
    expect(hint.text).toMatch(/not .*destination|not definitive/i);
  });
});
