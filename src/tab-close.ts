export type TabCloseScope = "others" | "right" | "disconnected" | "all";

export const DISCONNECTED_TAB_STATE = "ended";

export function selectTabsToClose<T extends { state: string }>(
  sessions: readonly T[],
  target: T,
  scope: TabCloseScope,
): T[] {
  switch (scope) {
    case "others":
      return sessions.filter((session) => session !== target);
    case "right": {
      const index = sessions.indexOf(target);
      return index < 0 ? [] : sessions.slice(index + 1);
    }
    case "disconnected":
      return sessions.filter((session) => session.state === DISCONNECTED_TAB_STATE);
    case "all":
      return [...sessions];
  }
}
