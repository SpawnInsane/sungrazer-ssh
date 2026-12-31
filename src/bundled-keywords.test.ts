import { afterEach, expect, it, vi } from "vitest";
import { KeywordDetector } from "./keyword-detection";
import { keywords } from "./keyword-highlighting";
import { parseKeywordIni } from "./keyword-ini";
import { highlightText } from "./highlight";

const files = import.meta.glob<string>("./keyword-defaults/*.ini", { eager: true, query: "?raw", import: "default" });

afterEach(() => {
  keywords.reload();
  vi.unstubAllGlobals();
});

it("ships five complete profiles with no skipped or unsafe rules", () => {
  expect(Object.keys(files)).toHaveLength(5);
  for (const [path, text] of Object.entries(files)) {
    const parsed = parseKeywordIni(text, path);
    expect(parsed.skipped, path).toBe(0);
    expect(parsed.rules.length, path).toBeGreaterThanOrEqual(20);
  }
});

it.each([
  ["Juniper", "Junos", "ge-0/0/0"],
  ["Nokia", "SR OS", "VPRN"],
  ["Adtran", "AOS", "line protocol is DOWN"],
  ["Cisco", "IOS XE", "GigabitEthernet0/1"],
  ["Arista", "EOS", "Ethernet1"],
])("detects %s and colours output without configuration", (name, os, sample) => {
  vi.stubGlobal("localStorage", { getItem: () => null });
  const detector = new KeywordDetector();
  expect(keywords.rules()).toEqual([]);
  detector.observe(new TextEncoder().encode(`Welcome to ${os} version 12.3\r\n`));
  const choice = detector.choice(keywords.sets);
  const profile = keywords.sets.find(set => set.name === name);
  expect(profile).toBeDefined();
  expect(choice).toEqual({ ids: [profile!.id], includeGlobal: true });
  expect(highlightText(sample, keywords.rules(choice))).toContain("\x1b[");
});
