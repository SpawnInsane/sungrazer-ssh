import type { KeywordChoice } from "./device-library";
import { createHighlighter, type KeywordRule, type KeywordSet } from "./highlight";
import { KeywordDetector } from "./keyword-detection";

export function sessionHighlighter(
  id: string | null,
  groups: ReadonlyMap<string, string>,
  resolve: (id: string, group: string) => KeywordChoice | "auto",
  rules: (choice: KeywordChoice) => KeywordRule[],
  sets?: () => readonly KeywordSet[],
) {
  const detector = sets ? new KeywordDetector() : undefined;
  let active: KeywordRule[] = [];
  const stream = createHighlighter(() => active);
  return {
    atBoundary: () => stream.atBoundary(),
    observeSoftware(software: string) { detector?.observeSoftware(software); },
    feed(chunk: Uint8Array) {
      // Observe before colouring so a banner can affect output in the same chunk.
      detector?.observe(chunk);
      const group = id ? groups.get(id) : undefined;
      const choice = id && group !== undefined ? resolve(id, group) : "auto";
      active = rules(choice !== "auto" ? choice : detector && sets ? detector.choice(sets()) : "global");
      return stream.feed(chunk);
    },
  };
}
