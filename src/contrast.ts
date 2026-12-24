/**
 * Compute the WCAG relative luminance contrast ratio between two hex colours.
 * Accepts both `#rgb` (3-digit) and `#rrggbb` (6-digit) formats.
 * Returns a number >= 1. A value of 1 means no contrast enforcement (default).
 */
export function contrastRatio(a: string, b: string): number {
  const parse = (hex: string): [number, number, number] => {
    const m = hex.match(/^#([0-9A-Fa-f]{3}|[0-9A-Fa-f]{6})$/i);
    if (!m) throw new Error(`Invalid hex colour: ${hex}`);
    const hexStr = m[1].length === 3
      ? m[1][0] + m[1][0] + m[1][1] + m[1][1] + m[1][2] + m[1][2]
      : m[1];
    const r = parseInt(hexStr.substring(0, 2), 16) / 255;
    const g = parseInt(hexStr.substring(2, 4), 16) / 255;
    const b = parseInt(hexStr.substring(4, 6), 16) / 255;
    return [r, g, b];
  };

  const toLinear = (c: number): number => {
    return c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
  };

  const [r1, g1, b1] = parse(a);
  const [r2, g2, b2] = parse(b);

  const l1 = 0.2126 * toLinear(r1) + 0.7152 * toLinear(g1) + 0.0722 * toLinear(b1);
  const l2 = 0.2126 * toLinear(r2) + 0.7152 * toLinear(g2) + 0.0722 * toLinear(b2);

  // Return the contrast ratio: lighter over darker + 0.05 normalization
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}
