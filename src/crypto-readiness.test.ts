import { describe, expect, it } from "vitest";
// @ts-ignore node:fs is available at test time; @types/node is not installed.
import { readFileSync } from "node:fs";
import { advisoryFor, assessCrypto, familyOf } from "./crypto-readiness";

type Registry = Record<string, string>;
const registry = JSON.parse(
  readFileSync(new URL("../crypto-registry.json", import.meta.url), "utf8"),
) as Registry;
const indexHtml: string = readFileSync(new URL("../index.html", import.meta.url), "utf8");

const FAMILIES = ["ML-KEM", "SNTRUP", "ML-DSA", "classical", "legacy"];

describe("shared crypto registry", () => {
  it("maps every exact SSH algorithm name to one of the shared families", () => {
    expect(Object.keys(registry).length).toBeGreaterThan(20);
    for (const [name, family] of Object.entries(registry)) {
      expect(FAMILIES, name).toContain(family);
    }
  });

  it("covers every name exercised by the Rust post-quantum tests", () => {
    expect(registry["mlkem768x25519-sha256"]).toBe("ML-KEM");
    expect(registry["mlkem768nistp256-sha256"]).toBe("ML-KEM");
    expect(registry["sntrup761x25519-sha512"]).toBe("SNTRUP");
    expect(registry["sntrup761x25519-sha512@openssh.com"]).toBe("SNTRUP");
    expect(registry["ssh-mldsa44-ed25519"]).toBe("ML-DSA");
    expect(registry["ssh-ed25519"]).toBe("classical");
    expect(registry["curve25519-sha256"]).toBe("classical");
    expect(registry["rsa-sha2-512"]).toBe("classical");
    expect(registry["ecdh-sha2-nistp256"]).toBe("classical");
    expect(registry["diffie-hellman-group16-sha512"]).toBe("classical");
  });

  it("keeps standalone Ed25519 and P-256 in the classical family", () => {
    for (const name of [
      "ssh-ed25519",
      "ssh-ed25519-cert-v01@openssh.com",
      "sk-ssh-ed25519@openssh.com",
      "sk-ssh-ed25519-cert-v01@openssh.com",
      "ecdsa-sha2-nistp256",
      "ecdsa-sha2-nistp256-cert-v01@openssh.com",
      "sk-ecdsa-sha2-nistp256@openssh.com",
      "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
      "ecdh-sha2-nistp256",
    ]) {
      expect(registry[name], name).toBe("classical");
    }
  });

  it("classifies legacy algorithms explicitly", () => {
    expect(registry["ssh-dss"]).toBe("legacy");
    expect(registry["ssh-dss-cert-v01@openssh.com"]).toBe("legacy");
    expect(registry["diffie-hellman-group14-sha1"]).toBe("legacy");
    expect(registry["hmac-sha1"]).toBe("legacy");
    expect(registry["aes256-cbc"]).toBe("legacy");
    expect(registry["ssh-rsa"]).toBe("legacy");
  });

  it("has no heuristic substring lookup", () => {
    expect(familyOf("mlkem768x25519-sha256")).toBe("ML-KEM");
    expect(familyOf("MLKEM768X25519-SHA256")).toBe("unknown");
    expect(familyOf("something-mlkem-ish")).toBe("unknown");
    expect(familyOf("experimental-xyz")).toBe("unknown");
    expect(familyOf("")).toBe("unknown");
  });
});

describe("NIST deprecation advisory lookup", () => {
  it("flags standalone Ed25519 host signatures, including certificate and security-key variants", () => {
    for (const name of [
      "ssh-ed25519",
      "ssh-ed25519-cert-v01@openssh.com",
      "sk-ssh-ed25519@openssh.com",
      "sk-ssh-ed25519-cert-v01@openssh.com",
    ]) {
      const advisory = advisoryFor(name);
      expect(advisory, name).not.toBeNull();
      expect(advisory!.kind).toBe("nist-deprecation");
      expect(advisory!.text).toContain("NIST");
      expect(advisory!.text).toMatch(/deprecat/i);
    }
  });

  it("flags standalone P-256 host signatures and P-256 ECDH, including certificate and security-key variants", () => {
    for (const name of [
      "ecdsa-sha2-nistp256",
      "ecdsa-sha2-nistp256-cert-v01@openssh.com",
      "sk-ecdsa-sha2-nistp256@openssh.com",
      "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
      "ecdh-sha2-nistp256",
    ]) {
      const advisory = advisoryFor(name);
      expect(advisory, name).not.toBeNull();
      expect(advisory!.kind).toBe("nist-deprecation");
    }
  });

  it("does not flag hybrids, P-384, P-521, RSA-SHA2, ML-DSA or ML-KEM as NIST-deprecated", () => {
    for (const name of [
      "mlkem768x25519-sha256",
      "mlkem768nistp256-sha256",
      "sntrup761x25519-sha512",
      "sntrup761x25519-sha512@openssh.com",
      "ssh-mldsa44-ed25519",
      "ssh-mldsa44",
      "ecdh-sha2-nistp384",
      "ecdh-sha2-nistp521",
      "ecdsa-sha2-nistp384",
      "ecdsa-sha2-nistp521",
      "rsa-sha2-512",
      "curve25519-sha256",
    ]) {
      expect(advisoryFor(name), name).toBeNull();
    }
  });
});

describe("crypto readiness assessment", () => {
  it("separates key exchange and server authentication into independent post-quantum findings", () => {
    const pqKexClassicalKey = assessCrypto("mlkem768x25519-sha256", "ssh-rsa");
    expect(pqKexClassicalKey.keyExchange.status).toBe("post-quantum");
    expect(pqKexClassicalKey.keyExchange.family).toBe("ML-KEM");
    expect(pqKexClassicalKey.serverAuthentication.status).toBe("legacy");
    expect(pqKexClassicalKey.serverAuthentication.legacy).toBe(true);

    const classicalKexPqKey = assessCrypto("sntrup761x25519-sha512", "ssh-mldsa44-ed25519");
    expect(classicalKexPqKey.keyExchange.status).toBe("post-quantum");
    expect(classicalKexPqKey.keyExchange.family).toBe("SNTRUP");
    expect(classicalKexPqKey.serverAuthentication.status).toBe("post-quantum");
    expect(classicalKexPqKey.serverAuthentication.family).toBe("ML-DSA");
  });

  it("also classifies ML-KEM and ML-DSA independently", () => {
    const result = assessCrypto("mlkem768nistp256-sha256", "ssh-mldsa65-ed25519");
    expect(result.keyExchange.family).toBe("ML-KEM");
    expect(result.serverAuthentication.family).toBe("ML-DSA");
    expect(result.keyExchange.status).toBe("post-quantum");
    expect(result.serverAuthentication.status).toBe("post-quantum");
  });

  it("always marks user authentication as unverified", () => {
    const result = assessCrypto("mlkem768x25519-sha256", "ssh-mldsa44-ed25519");
    expect(result.userAuthentication.status).toBe("unverified");
    expect(result.userAuthentication.label).toContain("User authentication");
    expect(result.userAuthentication.detail).toMatch(/not verified|unverified/i);
  });

  it("flags legacy SHA1 and DSS algorithms without calling classical migration deprecation", () => {
    for (const [kex, host] of [
      ["diffie-hellman-group14-sha1", "ssh-ed25519"],
      ["curve25519-sha256", "ssh-dss"],
      ["ecdh-sha2-nistp256", "ssh-rsa"],
    ]) {
      const result = assessCrypto(kex, host);
      expect(result.legacy).toBe(true);
    }
    const p384 = assessCrypto("ecdh-sha2-nistp384", "ecdsa-sha2-nistp384");
    expect(p384.legacy).toBe(false);
    expect(p384.keyExchange.status).toBe("classical");
    expect(p384.keyExchange.advisory).not.toBeNull();
    expect(p384.keyExchange.advisory!.text).not.toMatch(/deprecat/i);
    expect(p384.keyExchange.advisory!.text).not.toMatch(/\b20\d\d\b/);
    expect(p384.serverAuthentication.advisory!.text).not.toMatch(/deprecat/i);
    expect(p384.serverAuthentication.advisory!.text).not.toMatch(/\b20\d\d\b/);
  });

  it("attaches the specific NIST deprecation advisory to standalone Ed25519 and P-256", () => {
    const result = assessCrypto("ecdh-sha2-nistp256", "ssh-ed25519");
    expect(result.legacy).toBe(false);
    expect(result.keyExchange.status).toBe("classical");
    expect(result.keyExchange.advisory!.kind).toBe("nist-deprecation");
    expect(result.serverAuthentication.advisory!.kind).toBe("nist-deprecation");
    expect(result.keyExchange.advisory!.text).not.toMatch(/\b20\d\d\b/);
    expect(result.serverAuthentication.advisory!.text).not.toMatch(/\b20\d\d\b/);
  });

  it("leaves hybrids and P-384/P-521 with only the generic classical migration advisory", () => {
    const hybrid = assessCrypto("mlkem768nistp256-sha256", "ssh-mldsa44-ed25519");
    expect(hybrid.keyExchange.advisory).toBeNull();
    expect(hybrid.serverAuthentication.advisory).toBeNull();

    const p384 = assessCrypto("ecdh-sha2-nistp384", "ecdsa-sha2-nistp384");
    expect(p384.keyExchange.advisory!.kind).toBe("migration");
    expect(p384.serverAuthentication.advisory!.kind).toBe("migration");
  });

  it("treats unknown algorithms as unverified rather than safe or deprecated", () => {
    const result = assessCrypto("future-kex", "future-hostkey");
    expect(result.keyExchange.status).toBe("unverified");
    expect(result.keyExchange.family).toBe("unknown");
    expect(result.serverAuthentication.status).toBe("unverified");
    expect(result.serverAuthentication.family).toBe("unknown");
    expect(result.keyExchange.advisory).toBeNull();
    expect(result.serverAuthentication.advisory).toBeNull();
    expect(result.unverified).toBe(true);
  });
});

describe("Phase 1 status bar copy", () => {
  it("renames PQ Safe to PQ Key Exchange and removes the old claim", () => {
    expect(indexHtml).toContain("PQ Key Exchange");
    expect(indexHtml).not.toContain("PQ Safe");
  });
});
