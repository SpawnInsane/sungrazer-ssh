import { expect, it } from "vitest";
import { sessionHighlighter } from "./session-keywords";

it("keeps two streams independent and follows a saved device into its new folder", () => {
  const groups = new Map([["one", "Core"], ["two", "Edge"]]);
  const open = (id: string | null) => sessionHighlighter(id, groups,
    (_, group) => group === "Core" ? "off" : "global",
    choice => choice === "off" ? [] : [{ pattern: "UP", color: "#ff0000", bold: false, caseSensitive: true }]);
  const first = open("one"), second = open("two");
  const read = (stream: typeof first) => new TextDecoder().decode(stream.feed(new TextEncoder().encode("UP")));
  expect(read(first)).toBe("UP");
  expect(read(second)).toContain("\x1b[");
  groups.set("one", "Edge");
  expect(read(first)).toEqual(read(second));
  expect(read(open(null))).toEqual(read(second));
});
