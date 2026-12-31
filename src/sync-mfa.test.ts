import { describe, expect, it } from "vitest";
import { mfaOtpauthUri } from "./sync-mfa";

describe("MFA helpers", () => {
  it("builds a standard TOTP URI for the manual key and local QR", () => {
    expect(mfaOtpauthUri(" JBSWY3DPEHPK3PXP ")).toBe(
      "otpauth://totp/Sungrazer%20Sync?secret=JBSWY3DPEHPK3PXP&issuer=Sungrazer&algorithm=SHA1&digits=6&period=30",
    );
    expect(mfaOtpauthUri("jbsw y3dp ehpk 3pxp")).toBe(
      "otpauth://totp/Sungrazer%20Sync?secret=JBSWY3DPEHPK3PXP&issuer=Sungrazer&algorithm=SHA1&digits=6&period=30",
    );
    expect(() => mfaOtpauthUri("   ")).toThrow(/key/i);
  });
});