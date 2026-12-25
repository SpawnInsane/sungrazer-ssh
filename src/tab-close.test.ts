import { describe, expect, it } from "vitest";
import { selectTabsToClose } from "./tab-close";

const tab = (name: string, state = "open") => ({ name, state });
const names = (tabs: { name: string }[]) => tabs.map((entry) => entry.name);

describe("tab close actions", () => {
  const left = tab("left");
  const target = tab("target", "ended");
  const rightOpen = tab("right open");
  const rightEnded = tab("right ended", "ended");
  const sessions = [left, target, rightOpen, rightEnded];

  it("closes every tab except the one that was right-clicked", () => {
    expect(names(selectTabsToClose(sessions, target, "others"))).toEqual(["left", "right open", "right ended"]);
  });

  it("closes only the tabs to the right of the clicked tab", () => {
    expect(names(selectTabsToClose(sessions, target, "right"))).toEqual(["right open", "right ended"]);
    expect(selectTabsToClose(sessions, sessions[3], "right")).toEqual([]);
    expect(selectTabsToClose(sessions, left, "right")).toEqual([target, rightOpen, rightEnded]);
  });

  it("closes only disconnected tabs, whichever tab was clicked", () => {
    expect(names(selectTabsToClose(sessions, left, "disconnected"))).toEqual(["target", "right ended"]);
    expect(selectTabsToClose([left, rightOpen], left, "disconnected")).toEqual([]);
  });

  it("closes every tab, including the clicked one", () => {
    expect(selectTabsToClose(sessions, target, "all")).toEqual(sessions);
  });

  it("returns a new list for all tabs so removal cannot skip an entry", () => {
    const all = selectTabsToClose(sessions, target, "all");
    expect(all).not.toBe(sessions);
  });
});
