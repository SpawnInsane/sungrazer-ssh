/** Enter on a disconnected tab reconnects it instead of typing into a dead session. */
export function isReconnectOnEnter(state: string, data: string): boolean {
  return state === "ended" && data === "\r";
}
