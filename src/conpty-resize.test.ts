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
    const continuation = [
      beforeGuard.getLine(beforeGuard.baseY)?.translateToString(true),
      beforeGuard.getLine(beforeGuard.baseY + 1)?.translateToString(true),
    ];
    finishConptyResize(terminal, guard, (sequence) => { terminal.write(sequence); });
    await write(terminal, "");
    const buffer = terminal.buffer.active;
    const top = buffer.getLine(buffer.baseY);
    expect(top).toBeTruthy();
    expect(top?.isWrapped).toBe(false);
    // Without ConPTY's repaint the guard rows hold copies of the continuation
    // rows that moved into the scrollback instead of blank holes.
    expect(buffer.getLine(buffer.baseY)?.translateToString(true)).toBe(continuation[0]);
    expect(buffer.getLine(buffer.baseY + 1)?.translateToString(true)).toBe(continuation[1]);
    expect(numberedLines(terminal)).toEqual(shortLines);
    terminal.dispose();
  });

  it("keeps guard copies free of blank holes when a later resize pushes them into the scrollback", async () => {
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
    await write(terminal, `start\r\n${shortLines.join("\r\n")}\r\nprompt$ `);
    const guard = beginConptyResize(terminal);
    terminal.resize(17, 11);
    // No ConPTY repaint arrives (coalesced during a drag); the guard copies stand in.
    finishConptyResize(terminal, guard, (sequence) => { terminal.write(sequence); });
    terminal.resize(17, 8);
    await write(terminal, "");
    const buffer = terminal.buffer.active;
    for (let y = 0; y < buffer.length; y += 1) {
      const line = buffer.getLine(y);
      if (!line) break;
      expect(line.translateToString(true)).not.toBe("");
    }
    terminal.dispose();
  });

  it("keeps the buffer intact through a drag burst with one settled correction", async () => {
    const longLines = Array.from(
      { length: 30 },
      (_, index) => `D${String(index).padStart(3, "0")}-${"0123456789".repeat(5)}`,
    );
    const terminal = new Terminal({
      allowProposedApi: true,
      cols: 101,
      rows: 24,
      scrollback: 2000,
      windowsPty: conptyCompatibility(26300),
    });
    terminal.loadAddon(new Unicode11Addon());
    terminal.unicode.activeVersion = "11";
    await write(terminal, `root@host:~# ${longLines.join("\r\n")}\r\nroot@host:~# `);
    const snapshot = (): { length: number; baseY: number; cursor: string; rows: string[] } => {
      const buffer = terminal.buffer.active;
      const rows: string[] = [];
      for (let y = 0; y < buffer.length; y += 1) {
        const line = buffer.getLine(y);
        if (!line) break;
        rows.push(`${line.isWrapped ? "w" : " "}${line.translateToString(true)}`);
      }
      return {
        length: buffer.length,
        baseY: buffer.baseY,
        cursor: `${buffer.cursorX},${buffer.cursorY}`,
        rows,
      };
    };
    const before = snapshot();
    // A drag resizes xterm.js every frame; the PTY only learns the final size.
    const guard = beginConptyResize(terminal);
    for (const [cols, rows] of [
      [96, 23], [90, 22], [84, 21], [78, 20], [72, 20], [66, 21],
      [60, 22], [66, 22], [72, 23], [80, 24], [90, 24], [101, 24],
    ]) {
      terminal.resize(cols, rows);
    }
    finishConptyResize(terminal, guard, (sequence) => { terminal.write(sequence); });
    await write(terminal, "");
    expect(snapshot()).toEqual(before);
    terminal.dispose();
  });
});
