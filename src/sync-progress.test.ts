import { describe, expect, it } from "vitest";
import { syncProgressLabel, syncProgressPercent, type SyncProgressStage } from "./sync-progress";

describe("sync progress", () => {
  it("fills each stage's band without ever moving backwards", () => {
    expect(syncProgressPercent("connecting", 0, 1)).toBe(2);
    expect(syncProgressPercent("connecting", 1, 1)).toBe(10);
    expect(syncProgressPercent("preparing", 0, 1)).toBe(10);
    expect(syncProgressPercent("preparing", 1, 1)).toBe(38);
    expect(syncProgressPercent("unlocking", 0, 1)).toBe(10);
    expect(syncProgressPercent("unlocking", 1, 1)).toBe(38);
    expect(syncProgressPercent("syncing", 0, 40)).toBe(38);
    expect(syncProgressPercent("syncing", 20, 40)).toBe(61);
    expect(syncProgressPercent("syncing", 40, 40)).toBe(84);
    expect(syncProgressPercent("uploading", 0, 1)).toBe(84);
    expect(syncProgressPercent("uploading", 1, 1)).toBe(94);
    expect(syncProgressPercent("finishing", 0, 1)).toBe(94);
    expect(syncProgressPercent("finishing", 1, 1)).toBe(99);
    expect(syncProgressPercent("done", 1, 1)).toBe(100);
  });

  it("keeps a stage with nothing to count inside its own band", () => {
    expect(syncProgressPercent("syncing", 0, 0)).toBe(38);
    expect(syncProgressPercent("syncing", 5, 0)).toBe(38);
    expect(syncProgressPercent("preparing", 0, 0)).toBe(10);
  });

  it("clamps a count that overshoots the record total", () => {
    expect(syncProgressPercent("syncing", 60, 40)).toBe(84);
    expect(syncProgressPercent("connecting", 5, 1)).toBe(10);
  });

  it("stays monotonic across the stage order", () => {
    const order: SyncProgressStage[] = [
      "connecting",
      "preparing",
      "syncing",
      "uploading",
      "finishing",
      "done",
    ];
    let last = 0;
    for (const stage of order) {
      const value = syncProgressPercent(stage, 1, 1);
      expect(value).toBeGreaterThanOrEqual(last);
      last = value;
    }
  });

  it("names the stage that is running, with countable work", () => {
    expect(syncProgressLabel("connecting")).toBe("Checking the sync location…");
    expect(syncProgressLabel("preparing")).toBe("Preparing encryption keys…");
    expect(syncProgressLabel("unlocking")).toBe("Unlocking the sync file…");
    expect(syncProgressLabel("syncing")).toBe("Receiving and sending changes…");
    expect(syncProgressLabel("syncing", 12, 40)).toBe("Receiving and sending changes… 12 of 40 records");
    expect(syncProgressLabel("syncing", 1, 1)).toBe("Receiving and sending changes… 1 of 1 record");
    expect(syncProgressLabel("uploading")).toBe("Sending changes to the sync location…");
    expect(syncProgressLabel("finishing")).toBe("Applying incoming changes and saving…");
    expect(syncProgressLabel("done")).toBe("Sync complete");
  });
});
