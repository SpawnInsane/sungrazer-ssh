import { describe, expect, it } from "vitest";
// @ts-ignore -- no @types/node in this project; readFileSync exists at test time.
import { readFileSync } from "node:fs";

const styleCss: string = readFileSync(new URL("./style.css", import.meta.url), "utf8");

describe("focus rings", () => {
  it("draws keyboard focus rings inside controls so edges cannot clip them", () => {
    const rule = styleCss.match(/button:focus-visible,\s*input:focus-visible[^{]*\{([^}]*)\}/);
    expect(rule?.[1]).toContain("outline-offset: -2px");
  });

  it("never uses a positive outline offset anywhere in the stylesheet", () => {
    const offsets = [...styleCss.matchAll(/outline-offset:\s*(-?\d+(?:\.\d+)?)px/g)].map((match) => Number(match[1]));
    expect(offsets.length).toBeGreaterThan(0);
    expect(offsets.filter((value) => value > 0)).toEqual([]);
  });
});
