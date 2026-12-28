import { describe, expect, it } from "vitest";
import { isReconnectOnEnter } from "./reconnect-input";

describe("Enter on a disconnected tab", () => {
  it("reconnects only when the session has ended", () => {
    expect(isReconnectOnEnter("ended", "\r")).toBe(true);
    expect(isReconnectOnEnter("open", "\r")).toBe(false);
    expect(isReconnectOnEnter("starting", "\r")).toBe(false);
    expect(isReconnectOnEnter("stopping", "\r")).toBe(false);
  });

  it("leaves other input alone", () => {
    expect(isReconnectOnEnter("ended", "")).toBe(false);
    expect(isReconnectOnEnter("ended", "ls\r")).toBe(false);
    expect(isReconnectOnEnter("ended", "\n")).toBe(false);
    expect(isReconnectOnEnter("ended", "\x1b\r")).toBe(false);
  });
});
