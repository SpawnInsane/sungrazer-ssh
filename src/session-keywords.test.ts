import { expect, it } from "vitest";
import { KeywordDetector } from "./keyword-detection";

it("stops rescanning startup text after the observation window, but refreshes on edits", () => {
  const detector = new KeywordDetector();
  detector.observe(new TextEncoder().encode("Welcome to ExampleOS version 7.2\n" + " ".repeat(32768)));
  let reads = 0;
  const sets = [{ id: "a", get name() { reads++; return "ExampleOS"; }, enabled: false, rules: [] }];
  expect(detector.choice(sets)).toEqual({ ids: ["a"], includeGlobal: true });
  const initial = reads;
  detector.choice(sets);
  expect(reads).toBe(initial);
  expect(detector.choice([{ ...sets[0], name: "OtherOS" }])).toBe("global");
  detector.observeSoftware("OtherOS_1.2");
  expect(detector.choice([{ ...sets[0], name: "OtherOS" }])).toEqual({ ids: ["a"], includeGlobal: true });
});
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
it("selects a set from a login banner with no folder or saved device", () => {
  const rules = [{ pattern: "UP", color: "#ff0000", bold: false, caseSensitive: true }];
  const open = () => sessionHighlighter(null, new Map(), () => "auto",
    choice => typeof choice === "object" && choice.ids.includes("a") ? rules : [],
    () => [{ id: "a", name: "ExampleOS", enabled: false, rules }]);
  const first = open(), other = open();
  const send = (stream: typeof first, text: string) => new TextDecoder().decode(stream.feed(new TextEncoder().encode(text)));
  expect(send(first, "Welcome to ExampleOS version 7.2\r\nUP")).toContain("\x1b[");
  expect(send(other, "UP")).toBe("UP");
  other.observeSoftware("ExampleOS_7.2");
  expect(send(other, "UP")).toContain("\x1b[");
});
