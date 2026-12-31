import { describe, expect, it } from "vitest";
import {
  deleteKeywordProfiles,
  normalizeKeywordChoice,
  normalizeKeywordKey,
  parseKeywordProfiles,
  renameKeywordProfiles,
  resolveKeywordChoice,
  type KeywordChoice,
} from "./device-library";

const custom = (ids: string[], includeGlobal: boolean): KeywordChoice => ({ ids, includeGlobal });

describe("keyword profile assignment keys", () => {
  it("keeps device ids intact and canonicalises folder paths", () => {
    expect(normalizeKeywordKey("device:abc-123")).toBe("device:abc-123");
    expect(normalizeKeywordKey("folder: Lab / Core / ")).toBe("folder:Lab/Core");
    expect(normalizeKeywordKey("folder:Core//Edge")).toBe("folder:Core/Edge");
  });

  it("rejects malformed keys", () => {
    expect(() => normalizeKeywordKey("")).toThrow(/key/i);
    expect(() => normalizeKeywordKey("device:")).toThrow(/key/i);
    expect(() => normalizeKeywordKey("device:   ")).toThrow(/key/i);
    expect(() => normalizeKeywordKey("folder:")).toThrow(/key/i);
    expect(() => normalizeKeywordKey("folder: / ")).toThrow(/key/i);
    expect(() => normalizeKeywordKey("Core")).toThrow(/key/i);
    expect(() => normalizeKeywordKey("other:Core")).toThrow(/key/i);
  });
});

describe("keyword profile choice validation", () => {
  it("accepts the global and off sentinels", () => {
    expect(normalizeKeywordChoice("global")).toBe("global");
    expect(normalizeKeywordChoice("off")).toBe("off");
  });

  it("normalizes custom choices without changing field meaning", () => {
    expect(normalizeKeywordChoice({ ids: ["b", "a", "b"], includeGlobal: true }))
      .toEqual(custom(["b", "a"], true));
    expect(normalizeKeywordChoice({ ids: ["a"], includeGlobal: false }))
      .toEqual(custom(["a"], false));
    expect(normalizeKeywordChoice({ ids: [], includeGlobal: true }))
      .toEqual(custom([], true));
  });

  it("rejects malformed choices", () => {
    for (const bad of [
      null, "inherit", "", 1, [], { ids: ["a"] }, { includeGlobal: true },
      { ids: "a", includeGlobal: true }, { ids: ["a", 1], includeGlobal: true },
      { ids: ["a", ""], includeGlobal: true }, { ids: ["a", "  "], includeGlobal: true },
      { ids: ["a"], includeGlobal: "yes" },
    ]) {
      expect(() => normalizeKeywordChoice(bad)).toThrow(/keyword/i);
    }
  });

  it("sanitises stored maps and drops invalid keys and choices", () => {
    expect(parseKeywordProfiles({
      "folder: Lab ": "off",
      "device:a": custom(["x", "x"], false),
      "device:": "global",
      "folder:": "off",
      "bogus:key": "global",
      "device:b": { ids: "nope", includeGlobal: true },
      "device:c": "inherit",
    })).toEqual({
      "folder:Lab": "off",
      "device:a": custom(["x"], false),
    });
    expect(parseKeywordProfiles(null)).toEqual({});
    expect(parseKeywordProfiles([])).toEqual({});
    expect(parseKeywordProfiles("off")).toEqual({});
  });
});

describe("effective keyword assignments", () => {
  const profiles: Record<string, KeywordChoice> = {
    "folder:Lab/Routers": custom(["warn"], true),
    "folder:Lab": "off",
    "folder:Lab/Routers/Core": "global",
    "device:d1": custom(["err"], false),
  };

  it("uses the device assignment before any folder", () => {
    expect(resolveKeywordChoice(profiles, "d1", "Lab/Routers/Core")).toEqual(custom(["err"], false));
  });

  it("walks from the nearest parent folder outwards", () => {
    expect(resolveKeywordChoice(profiles, "d2", "Lab/Routers/Edge")).toEqual(custom(["warn"], true));
    expect(resolveKeywordChoice(profiles, "d2", "Lab/Routers")).toEqual(custom(["warn"], true));
    expect(resolveKeywordChoice(profiles, "d2", "Lab/Routers/Core")).toBe("global");
    expect(resolveKeywordChoice(profiles, "d2", "Lab/Routers/Core/Edge")).toBe("global");
    expect(resolveKeywordChoice(profiles, "d2", "Lab/Routers/Core/Deep")).toBe("global");
    expect(resolveKeywordChoice(profiles, "d2", "Lab/Switches")).toBe("off");
  });

  it("falls back to automatic detection when nothing matches", () => {
    expect(resolveKeywordChoice(profiles, "d2", "")).toBe("auto");
    expect(resolveKeywordChoice(profiles, "d2", "Storage")).toBe("auto");
    expect(resolveKeywordChoice(undefined, "d1", "Lab")).toBe("auto");
    expect(resolveKeywordChoice({}, "d1", "Lab")).toBe("auto");
  });

  it("returns auto only when there is no explicit device or folder assignment", () => {
    expect(resolveKeywordChoice({ "device:d1": "global" }, "d1", "Lab")).toBe("global");
    expect(resolveKeywordChoice({ "folder:Lab": "global" }, "d1", "Lab")).toBe("global");
    expect(resolveKeywordChoice({ "device:d1": { ids: ["x"], includeGlobal: false } }, "d1", "Lab"))
      .toEqual(custom(["x"], false));
    expect(resolveKeywordChoice({ "folder:Lab": "off" }, "d1", "Lab")).toBe("off");
  });

  it("treats folder groups as canonical paths", () => {
    expect(resolveKeywordChoice({ "folder:Lab/Core": "off" }, "d2", " Lab / Core / ")).toBe("off");
  });
});

describe("moving and renaming keyword assignments", () => {
  it("remaps a renamed folder and its descendants only", () => {
    const profiles: Record<string, KeywordChoice> = {
      "device:a": custom(["a"], true),
      "folder:Lab": "off",
      "folder:Lab/Core": custom(["core"], false),
      "folder:Lab2": "global",
      "folder:Other": "off",
    };
    expect(renameKeywordProfiles(profiles, "Lab", "Lab/Edge")).toEqual({
      "device:a": custom(["a"], true),
      "folder:Lab/Edge": "off",
      "folder:Lab/Edge/Core": custom(["core"], false),
      "folder:Lab2": "global",
      "folder:Other": "off",
    });
  });

  it("canonicalises paths when remapping", () => {
    expect(renameKeywordProfiles({ "folder:Lab/Core": "off" }, " Lab ", "New / Place ")).toEqual({
      "folder:New/Place/Core": "off",
    });
  });

  it("rejects a remap that would overwrite an existing folder assignment", () => {
    const profiles: Record<string, KeywordChoice> = {
      "folder:Lab": "off",
      "folder:Lab/Core": custom(["core"], false),
      "folder:Storage": "global",
      "device:a": custom(["a"], true),
    };
    expect(() => renameKeywordProfiles(profiles, "Lab", "Storage")).toThrow(/already/i);
    expect(profiles).toEqual({
      "folder:Lab": "off",
      "folder:Lab/Core": custom(["core"], false),
      "folder:Storage": "global",
      "device:a": custom(["a"], true),
    });
  });

  it("does not mutate the input map", () => {
    const profiles: Record<string, KeywordChoice> = { "folder:Lab": "off" };
    const result = renameKeywordProfiles(profiles, "Lab", "Storage");
    expect(profiles).toEqual({ "folder:Lab": "off" });
    expect(result).toEqual({ "folder:Storage": "off" });
  });
});

describe("deleting keyword assignments", () => {
  it("removes deleted folders and their subtree plus deleted devices", () => {
    const profiles: Record<string, KeywordChoice> = {
      "device:keep": "off",
      "device:drop": "global",
      "folder:Lab": "off",
      "folder:Lab/Core": custom(["x"], true),
      "folder:Lab2": "off",
      "folder:Storage": "global",
    };
    expect(deleteKeywordProfiles(profiles, ["Lab", "Lab/Core"], ["drop"])).toEqual({
      "device:keep": "off",
      "folder:Lab2": "off",
      "folder:Storage": "global",
    });
  });

  it("canonicalises deletion inputs", () => {
    expect(deleteKeywordProfiles({ "folder:Lab/Core": "off" }, [" Lab / Core "], [])).toEqual({});
  });
});
