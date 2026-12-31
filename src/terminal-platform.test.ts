import { describe, expect, it } from "vitest";
import { conptyCompatibility, sessionUsesConpty } from "./terminal-platform";

describe("conptyCompatibility", () => {
  it("reports ConPTY with the host build on Windows", () => {
    expect(conptyCompatibility(26300)).toEqual({ backend: "conpty", buildNumber: 26300 });
    expect(conptyCompatibility(19045)).toEqual({ backend: "conpty", buildNumber: 19045 });
  });

  it("omits the hint outside Windows or with an unusable build", () => {
    for (const build of [null, undefined, 0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      expect(conptyCompatibility(build)).toBeUndefined();
    }
  });
});

describe("sessionUsesConpty", () => {
  it("is true only for PTY-backed session kinds", () => {
    for (const kind of ["ssh", "sftp", "local"] as const) expect(sessionUsesConpty(kind)).toBe(true);
    for (const kind of ["telnet", "raw", "serial"] as const) expect(sessionUsesConpty(kind)).toBe(false);
  });
});
