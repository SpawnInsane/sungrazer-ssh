import { describe, expect, it } from "vitest";
import { pickerLogins, savedLoginEnabled, savedLoginPickerVisible, vaultLogins } from "./credential-vault";
import type { Credential } from "./desktop";

const shared: Credential = {
  id: "shared-1",
  name: "Core switch",
  username: "netops",
  scope: "shared",
};
const session: Credential = {
  id: "session-1",
  name: "Lab",
  username: "netops",
  scope: "session",
};

describe("credential vault scoping", () => {
  it("keeps session logins out of the shared vault list", () => {
    expect(vaultLogins([shared, session])).toEqual([shared]);
  });

  it("offers only shared logins to devices that use none", () => {
    expect(pickerLogins([shared, session], null).map(({ label }) => label)).toEqual([
      "Core switch · netops",
    ]);
  });

  it("keeps the login a session device already uses, marked as its own", () => {
    const options = pickerLogins([shared, session], "session-1");
    expect(options.map(({ label }) => label)).toEqual([
      "Core switch · netops",
      "Lab · netops (this session)",
    ]);
    expect(options[1].credential.id).toBe("session-1");
  });

  it("leaves an unknown selection to the unavailable placeholder", () => {
    expect(pickerLogins([shared, session], "gone-1")).toHaveLength(1);
  });
});

describe("saved login picker visibility", () => {
  it("offers the picker to saved devices and Express connect in the desktop app", () => {
    expect(savedLoginPickerVisible("device", true, true)).toBe(true);
    expect(savedLoginPickerVisible("quick", true, true)).toBe(true);
  });

  it("hides the picker in connection defaults and outside the desktop app", () => {
    expect(savedLoginPickerVisible("defaults", true, true)).toBe(false);
    expect(savedLoginPickerVisible("quick", true, false)).toBe(false);
  });

  it("hides the picker for transports that cannot carry a saved password", () => {
    expect(savedLoginPickerVisible("quick", false, true)).toBe(false);
    expect(savedLoginPickerVisible("device", false, true)).toBe(false);
  });

  it("only submits a saved login for SSH and SFTP connections outside defaults", () => {
    expect(savedLoginEnabled("quick", true)).toBe(true);
    expect(savedLoginEnabled("device", true)).toBe(true);
    expect(savedLoginEnabled("quick", false)).toBe(false);
    expect(savedLoginEnabled("defaults", true)).toBe(false);
  });
});
