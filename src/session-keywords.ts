import type { KeywordChoice } from "./device-library";
import { createHighlighter, type KeywordRule } from "./highlight";

export function sessionHighlighter(
  id: string | null,
  groups: ReadonlyMap<string, string>,
  resolve: (id: string, group: string) => KeywordChoice,
  rules: (choice: KeywordChoice) => KeywordRule[],
) {
  return createHighlighter(() => {
    const group = id ? groups.get(id) : undefined;
    return rules(id && group !== undefined ? resolve(id, group) : "global");
  });
}
