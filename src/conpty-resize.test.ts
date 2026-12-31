import { describe, expect, it } from "vitest";
import { Terminal } from "@xterm/headless";
import { Unicode11Addon } from "@xterm/addon-unicode11";
import { beginConptyResize, finishConptyResize } from "./conpty-resize";
import { conptyCompatibility } from "./terminal-platform";
import capture from "./fixtures/conpty-resize.json";

interface CaptureCase {
  /** Terminal sizes: the first is the starting size, the rest are resize targets in order. */
  sizes: number[][];
  /** Base64 output after startup, before printing. */
  startup: string;
  /** Base64 output of the 40 numbered lines. */
  pre: string;
  /** Base64 ConPTY repaint for each resize target, in order. */
  repaints: string[];
}

const cases = capture as unknown as Record<"drag" | "grow", CaptureCase>;

const expectedLines = Array.from(
  { length: 40 },
  (_, index) => `L${String(index).padStart(3, "0")}-${"abcdefghij".repeat(10)}`,
);

function bytes(base64: string): Uint8Array {
  return Uint8Array.from(atob(base64), (character) => character.charCodeAt(0));
}

function write(terminal: Terminal, data: string | Uint8Array): Promise<void> {
  return new Promise((resolve) => terminal.write(data, resolve));
}

/** Join wrapped buffer rows into logical lines, as a user sees them. */
function numberedLines(terminal: Terminal): string[] {
  const buffer = terminal.buffer.active;
  const lines: string[] = [];
  for (let y = 0; y < buffer.length; y += 1) {
    const line = buffer.getLine(y);
    if (!line) continue;
    const text = line.translateToString(false);
    if (line.isWrapped && lines.length > 0) lines[lines.length - 1] += text;
    else lines.push(text);
  }
  return lines
    .filter((line) => /^L\d{3}-/.test(line))
    .map((line) => line.replace(/\s+$/, ""));
}

async function replay(data: CaptureCase, conpty: boolean): Promise<Terminal> {
  const [cols, rows] = data.sizes[0];
  const terminal = new Terminal({
    allowProposedApi: true,
    cols,
    rows,
    scrollback: 5000,
    ...(conpty ? { windowsPty: conptyCompatibility(26300) } : {}),
  });
  terminal.loadAddon(new Unicode11Addon());
  terminal.unicode.activeVersion = "11";
  await write(terminal, bytes(data.startup));
  await write(terminal, bytes(data.pre));
  for (let step = 0; step < data.repaints.length; step += 1) {
    const [nextCols, nextRows] = data.sizes[step + 1];
    const guard = beginConptyResize(terminal);
    terminal.resize(nextCols, nextRows);
    finishConptyResize(terminal, guard, (sequence) => { terminal.write(sequence); });
    await write(terminal, bytes(data.repaints[step]));
  }
  return terminal;
}

describe("ConPTY resize correction", () => {
  it("keeps every numbered line through a window drag and back", async () => {
    const terminal = await replay(cases.drag, true);
    expect(numberedLines(terminal)).toEqual(expectedLines);
    terminal.dispose();
  });

  it("keeps every numbered line when widening after a narrow resize", async () => {
    const terminal = await replay(cases.grow, true);
    expect(numberedLines(terminal)).toEqual(expectedLines);
    terminal.dispose();
  });

  it("loses lines on the same ConPTY output without the windowsPty hint", async () => {
    const terminal = await replay(cases.grow, false);
    expect(numberedLines(terminal)).not.toEqual(expectedLines);
    terminal.dispose();
  });

  it("leaves terminals without the ConPTY hint on plain xterm resizing", () => {
    const terminal = new Terminal({ allowProposedApi: true, cols: 80, rows: 24 });
    expect(beginConptyResize(terminal)).toBeNull();
    terminal.dispose();
  });

  it("skips the full-screen and scroll-region cases", async () => {
    const terminal = new Terminal({ allowProposedApi: true, cols: 80, rows: 24, windowsPty: conptyCompatibility(26300) });
    await write(terminal, "\u001b[?1049h");
    expect(beginConptyResize(terminal)).toBeNull();
    await write(terminal, "\u001b[?1049l\u001b[2;10r");
    expect(beginConptyResize(terminal)).toBeNull();
    await write(terminal, "\u001b[r");
    expect(beginConptyResize(terminal)).not.toBeNull();
    terminal.dispose();
  });

  it("skips the correction when the output stream may be mid-sequence", async () => {
    const terminal = await replay(cases.grow, true);
    const [cols, rows] = cases.grow.sizes[0];
    terminal.resize(cols, rows);
    const guard = beginConptyResize(terminal);
    terminal.resize(cases.grow.sizes[2][0], cases.grow.sizes[2][1]);
    expect(() => finishConptyResize(terminal, guard, null)).not.toThrow();
    terminal.dispose();
  });

  it("moves every visible row of a multi-row wrapped line out of the viewport", async () => {
    const shortLines = Array.from(
      { length: 40 },
      (_, index) => `L${String(index).padStart(3, "0")}-${"abcde".repeat(10)}`,
    );
    const terminal = new Terminal({
      allowProposedApi: true,
      cols: 24,
      rows: 11,
      scrollback: 500,
      windowsPty: conptyCompatibility(26300),
    });
    terminal.loadAddon(new Unicode11Addon());
    terminal.unicode.activeVersion = "11";
    await write(terminal, `start\r\n${shortLines.join("\r\n")}\r\n`);
    const guard = beginConptyResize(terminal);
    terminal.resize(17, 11);
    const beforeGuard = terminal.buffer.active;
    expect(beforeGuard.getLine(beforeGuard.baseY)?.isWrapped).toBe(true);
    expect(beforeGuard.getLine(beforeGuard.baseY + 1)?.isWrapped).toBe(true);
    finishConptyResize(terminal, guard, (sequence) => { terminal.write(sequence); });
    await write(terminal, "");
    const top = terminal.buffer.active.getLine(terminal.buffer.active.baseY);
    expect(top).toBeTruthy();
    expect(top?.isWrapped).toBe(false);
    expect(top?.translateToString(true)).toBe("");
    expect(numberedLines(terminal)).toEqual(shortLines);
    terminal.dispose();
  });
});
