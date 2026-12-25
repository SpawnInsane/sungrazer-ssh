import { describe, expect, it } from "vitest";
import {
  AA_CONTRAST_FLOOR,
  backgroundLayerStyle,
  backgroundWithAlpha,
  DEFAULT_TERMINAL_BACKGROUND,
  effectiveContrastFloor,
  effectiveThemeAlpha,
  IMAGE_MIN_OPACITY,
  isTranslucent,
  normalizeTerminalBackground,
  parseBackgroundImage,
  validateBackgroundImage,
} from "./terminal-background";

const PNG = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==";

describe("terminal background", () => {
  it("clamps opacity, blur, dim, and fit", () => {
    expect(normalizeTerminalBackground({ opacity: 0.05, blur: 999, dim: 5, fit: "nope" as never })).toEqual({
      opacity: 0.2,
      blur: 40,
      dim: 0.9,
      fit: "cover",
      image: "",
    });
    expect(normalizeTerminalBackground({ opacity: Number.NaN, blur: -3, dim: -1 })).toEqual({
      opacity: 1,
      blur: 0,
      dim: 0,
      fit: "cover",
      image: "",
    });
    expect(normalizeTerminalBackground()).toEqual(DEFAULT_TERMINAL_BACKGROUND);
  });

  it("accepts raster data URLs and rejects SVG, remote URLs, and oversized images", () => {
    expect(validateBackgroundImage(PNG)).toBe(PNG);
    expect(validateBackgroundImage("")).toBe("");
    expect(() => validateBackgroundImage("data:image/svg+xml;base64,PHN2Zz4=")).toThrow(/SVG/);
    expect(() => validateBackgroundImage("https://example.com/bg.png")).toThrow(/data URL/);
    expect(() => validateBackgroundImage("data:image/png;base64,PGh0bWw+PC9odG1sPg==")).toThrow(/bytes match/);
    expect(() => validateBackgroundImage(`data:image/jpeg;base64,${PNG.split(",")[1]}`)).toThrow(/bytes match/);
    expect(() => validateBackgroundImage(`data:image/png;base64,${"A".repeat(2_000_001)}`)).toThrow(/too large/);
    expect(parseBackgroundImage("data:image/svg+xml;base64,PHN2Zz4=")).toBe("");
    expect(parseBackgroundImage(PNG)).toBe(PNG);
  });

  it("floors the theme alpha and raises the contrast floor when translucent or imaged", () => {
    expect(effectiveThemeAlpha({ ...DEFAULT_TERMINAL_BACKGROUND, opacity: 0.5 })).toBe(0.5);
    expect(effectiveThemeAlpha({ ...DEFAULT_TERMINAL_BACKGROUND, opacity: 0.2, image: PNG })).toBe(IMAGE_MIN_OPACITY);
    expect(effectiveThemeAlpha({ ...DEFAULT_TERMINAL_BACKGROUND, image: PNG })).toBe(1);
    expect(isTranslucent(DEFAULT_TERMINAL_BACKGROUND)).toBe(false);
    expect(isTranslucent({ ...DEFAULT_TERMINAL_BACKGROUND, opacity: 0.9 })).toBe(true);
    expect(isTranslucent({ ...DEFAULT_TERMINAL_BACKGROUND, image: PNG })).toBe(true);
    expect(effectiveContrastFloor(0, DEFAULT_TERMINAL_BACKGROUND)).toBe(0);
    expect(effectiveContrastFloor(0, { ...DEFAULT_TERMINAL_BACKGROUND, opacity: 0.8 })).toBe(AA_CONTRAST_FLOOR);
    expect(effectiveContrastFloor(7, { ...DEFAULT_TERMINAL_BACKGROUND, image: PNG })).toBe(7);
  });

  it("converts hex colours with alpha to rgba", () => {
    expect(backgroundWithAlpha("#0b111a", 0.6)).toBe("rgba(11, 17, 26, 0.6)");
    expect(backgroundWithAlpha("#fff", 0.5)).toBe("rgba(255, 255, 255, 0.5)");
    expect(backgroundWithAlpha("nope", 0.5)).toBe("nope");
  });

  it("derives background layer CSS for each fit mode", () => {
    const tiled = backgroundLayerStyle({ ...DEFAULT_TERMINAL_BACKGROUND, image: PNG, fit: "tile", blur: 8, dim: 0.5 });
    expect(tiled).toEqual({ image: `url("${PNG}")`, size: "auto", repeat: "repeat", blur: "8px", dim: "0.5" });
    const stretched = backgroundLayerStyle({ ...DEFAULT_TERMINAL_BACKGROUND, fit: "stretch" });
    expect(stretched).toEqual({ image: "none", size: "100% 100%", repeat: "no-repeat", blur: "0px", dim: "0" });
    const contained = backgroundLayerStyle({ ...DEFAULT_TERMINAL_BACKGROUND, fit: "contain", image: PNG });
    expect(contained.size).toBe("contain");
    expect(contained.repeat).toBe("no-repeat");
  });
});
