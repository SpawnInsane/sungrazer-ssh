/** Compute the WCAG relative luminance contrast ratio between two hex colours. */
export function contrastRatio(a: string, b: string): number {
  const parse = (hex: string): [number, number, number] => {
    const m = hex.match(/^#([0-9A-Fa-f]{3}|[0-9A-Fa-f]{6})$/);
    if (!m) throw new Error(`Invalid hex colour: ${hex}`);
    const digits = m[1].length === 3
      ? m[1].split("").map((digit) => digit + digit).join("")
      : m[1];
    return [0, 2, 4].map((index) => parseInt(digits.slice(index, index + 2), 16) / 255) as [number, number, number];
  };
  const toLinear = (channel: number): number =>
    channel <= 0.03928 ? channel / 12.92 : Math.pow((channel + 0.055) / 1.055, 2.4);
  const luminance = (hex: string): number => {
    const [r, g, b] = parse(hex);
    return 0.2126 * toLinear(r) + 0.7152 * toLinear(g) + 0.0722 * toLinear(b);
  };
  const first = luminance(a);
  const second = luminance(b);
  return (Math.max(first, second) + 0.05) / (Math.min(first, second) + 0.05);
}
