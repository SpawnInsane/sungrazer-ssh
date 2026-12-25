/**
 * Progress for setting up a sync and for manual syncs.
 *
 * Stages own fixed bands of the overall percentage, so the ring moves forward
 * even when a stage has nothing to count. `syncing` gets the widest band
 * because it walks every record key; the key-derivation stages
 * (`preparing`/`unlocking`) are slow on their own and share a band.
 */

export type SyncProgressStage =
  | "connecting"
  | "preparing"
  | "unlocking"
  | "syncing"
  | "uploading"
  | "finishing"
  | "done";

const bands: Record<SyncProgressStage, readonly [number, number]> = {
  connecting: [2, 10],
  preparing: [10, 38],
  unlocking: [10, 38],
  syncing: [38, 84],
  uploading: [84, 94],
  finishing: [94, 99],
  done: [100, 100],
};

/** Overall percentage for a stage `done` of `total` items through. */
export function syncProgressPercent(stage: SyncProgressStage, done = 1, total = 1): number {
  const [start, end] = bands[stage];
  if (!(total > 0)) return start;
  const fraction = Math.min(1, Math.max(0, done / total));
  return Math.round(start + (end - start) * fraction);
}

/** Caption shown under the ring for the current stage. */
export function syncProgressLabel(stage: SyncProgressStage, done = 0, total = 0): string {
  switch (stage) {
    case "connecting":
      return "Checking the sync location…";
    case "preparing":
      return "Preparing encryption keys…";
    case "unlocking":
      return "Unlocking the sync file…";
    case "syncing":
      return total > 0
        ? `Receiving and sending changes… ${done} of ${total} ${total === 1 ? "record" : "records"}`
        : "Receiving and sending changes…";
    case "uploading":
      return "Sending changes to the sync location…";
    case "finishing":
      return "Applying incoming changes and saving…";
    case "done":
      return "Sync complete";
  }
}
