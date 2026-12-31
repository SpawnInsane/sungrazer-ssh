/**
 * ConPTY-aware terminal resizing.
 *
 * On Windows every PTY-backed session runs under ConPTY, which keeps no
 * scrollback: on a resize it reflows and repaints its own visible screen from
 * the top. xterm.js reflows its whole buffer instead, so the two layouts can
 * disagree:
 *
 * - A wider grid rejoins wrapped rows, so xterm.js pulls rows back out of the
 *   scrollback into the viewport. ConPTY's repaint then writes over them and
 *   they are lost.
 * - A narrower grid rewraps lines, so xterm.js pushes rows into the scrollback
 *   and ConPTY's repaint repeats them.
 * - When the viewport's top row is the continuation of a line that began in the
 *   scrollback, ConPTY's repaint starts with the rest of that line on a row of
 *   its own, over the remainder xterm.js still shows there.
 *
 * The helpers here keep the top line of the viewport on the row ConPTY expects
 * so its repaint lands where the text is. They read xterm.js internals through
 * checked accessors; if a field is missing or renamed, the plain xterm.js
 * resize stands and nothing throws.
 */

/** The parts of an xterm.js terminal the resize helpers use. */
export interface ConptyTerminal {
  readonly cols: number;
  readonly rows: number;
  readonly options: {
    readonly windowsPty?: { readonly backend?: string; readonly buildNumber?: number };
  };
  readonly buffer: { readonly active: { readonly type: string } };
  resize(cols: number, rows: number): void;
  refresh?(start: number, end: number): void;
  write(data: string): void;
}

interface InternalLine {
  isWrapped?: boolean;
  clone?: () => InternalLine;
  getTrimmedLength?: () => number;
  getBg?: (column: number) => number;
}

interface InternalLines {
  length: number;
  get(index: number): InternalLine | undefined;
  pop(): unknown;
  splice?(start: number, deleteCount: number, ...items: unknown[]): void;
}

interface InternalBuffer {
  lines: InternalLines;
  ybase: number;
  ydisp: number;
  y: number;
  x: number;
  scrollTop: number;
  scrollBottom: number;
  savedY?: number;
  getNullCell?: () => unknown;
}

interface InternalBuffers {
  normal?: InternalBuffer;
  active?: InternalBuffer;
}

interface InternalBufferService {
  scroll?: (eraseAttr: unknown) => void;
  buffers?: InternalBuffers;
}

/** State captured before xterm.js resizes so the viewport can be realigned. */
export interface ConptyResizeGuard {
  /** First row of the logical line shown at the top of the viewport. */
  readonly anchor: InternalLine;
  /** The anchor's row within the viewport (nonzero when the top row continues a line from the scrollback). */
  readonly anchorRow: number;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

function isWrapped(line: InternalLine | undefined): boolean {
  return line !== undefined && line.isWrapped === true;
}

/** A row with no text, no wrap flag, and no coloured background cells. */
function isBlankLine(line: InternalLine | undefined, cols: number): boolean {
  if (!line || isWrapped(line)) return false;
  if (typeof line.getTrimmedLength !== "function" || typeof line.getBg !== "function") return false;
  if (line.getTrimmedLength() !== 0) return false;
  for (let column = 0; column < cols; column += 1) {
    // The top bits of xterm's background attribute hold the colour mode; a
    // cell with any background colour would be repainted by ConPTY.
    if ((line.getBg(column) & 0x3000000) !== 0) return false;
  }
  return true;
}

function coreOf(terminal: ConptyTerminal): Record<string, unknown> | null {
  const core = (terminal as unknown as Record<string, unknown>)._core;
  return isRecord(core) ? core : null;
}

function liveBuffer(terminal: ConptyTerminal): InternalBuffer | null {
  const core = coreOf(terminal);
  const buffer = core?.buffer;
  if (!isRecord(buffer)) return null;
  const lines = buffer.lines;
  if (!isRecord(lines)) return null;
  if (typeof lines.length !== "number" || typeof lines.get !== "function" || typeof lines.pop !== "function") return null;
  for (const field of ["ybase", "ydisp", "y", "x", "scrollTop", "scrollBottom"]) {
    if (typeof buffer[field] !== "number") return null;
  }
  if (buffer.savedY !== undefined && typeof buffer.savedY !== "number") return null;
  return buffer as unknown as InternalBuffer;
}

function bufferService(terminal: ConptyTerminal): InternalBufferService | null {
  const core = coreOf(terminal);
  const service = core?._bufferService;
  if (!isRecord(service)) return null;
  const buffers = service.buffers;
  if (!isRecord(buffers)) return null;
  return {
    scroll: typeof service.scroll === "function" ? (service.scroll as (eraseAttr: unknown) => void).bind(service) : undefined,
    buffers: buffers as unknown as InternalBuffers,
  };
}

/**
 * Capture what xterm.js shows at the top of the viewport before a resize.
 * Returns `null` when the terminal is not a plain ConPTY normal buffer (plain
 * resize is correct for those) or when the internals are unavailable.
 */
export function beginConptyResize(terminal: ConptyTerminal): ConptyResizeGuard | null {
  if (terminal.options.windowsPty?.backend !== "conpty") return null;
  if (terminal.buffer.active.type !== "normal") return null;
  const buffer = liveBuffer(terminal);
  if (!buffer) return null;
  // An app-managed scroll region repaints itself; correcting it would move
  // rows the app owns.
  if (buffer.scrollTop !== 0 || buffer.scrollBottom !== terminal.rows - 1) return null;
  let anchorIndex = buffer.ybase;
  while (anchorIndex < buffer.lines.length - 1 && isWrapped(buffer.lines.get(anchorIndex))) anchorIndex += 1;
  const anchor = buffer.lines.get(anchorIndex);
  if (!anchor) return null;
  return { anchor, anchorRow: anchorIndex - buffer.ybase };
}

/**
 * Realign the viewport after xterm.js resized a ConPTY terminal.
 *
 * `writeLocal` writes a VT sequence into the local terminal (never the PTY)
 * and must be `null` while the output stream may be mid-escape-sequence, as
 * injecting bytes then would be parsed as part of the app's sequence.
 */
export function finishConptyResize(
  terminal: ConptyTerminal,
  guard: ConptyResizeGuard | null,
  writeLocal: ((data: string) => void) | null,
): void {
  if (!guard) return;
  if (terminal.buffer.active.type !== "normal") return;
  const after = liveBuffer(terminal);
  if (!after) return;
  let anchorIndex = -1;
  for (let index = 0; index < after.lines.length; index += 1) {
    if (after.lines.get(index) === guard.anchor) {
      anchorIndex = index;
      break;
    }
  }
  if (anchorIndex < 0) return;
  const shift = anchorIndex - after.ybase - guard.anchorRow;
  if (shift > 0) {
    // xterm.js pulled scrollback rows into the viewport. Scroll the screen up
    // by the same amount so those rows return to the scrollback and blank rows
    // take their place for ConPTY's repaint, then put the cursor back on its
    // text (the newlines moved it down with the content).
    if (!writeLocal) return;
    const cursorRow = Math.max(1, after.y + 1 - shift);
    writeLocal(`\x1b[${terminal.rows};1H${"\n".repeat(shift)}\x1b[${cursorRow};${after.x + 1}H`);
    return;
  }
  let changed = false;
  // xterm.js pushed rows into the scrollback. Bring them back into the
  // viewport while there are blank rows below the cursor to drop.
  for (let remaining = -shift; remaining > 0 && after.ybase > 0; remaining -= 1) {
    if (after.y >= terminal.rows - 1) break;
    if (!isBlankLine(after.lines.get(after.lines.length - 1), terminal.cols)) break;
    after.lines.pop();
    const following = after.ydisp === after.ybase;
    after.ybase -= 1;
    if (following) after.ydisp = after.ybase;
    after.y += 1;
    if (after.savedY !== undefined) {
      after.savedY = Math.min(after.savedY, after.ybase + terminal.rows - 1);
    }
    changed = true;
  }
  if (guardTopContinuation(terminal, after)) changed = true;
  if (changed) {
    terminal.refresh?.(0, terminal.rows - 1);
    const core = coreOf(terminal);
    const viewport = core?._viewport;
    if (isRecord(viewport) && typeof viewport.queueSync === "function") viewport.queueSync();
  }
}

/**
 * When the top viewport row continues a line that started in the scrollback,
 * move the visible rows of that line into the scrollback and put copies of
 * those rows at the top of the viewport for ConPTY's repaint. The whole line
 * stays intact above, and ConPTY's repainted fragment lands on the copies
 * instead of over text. The copies keep the screen free of blank holes even
 * when a burst of resizes coalesces ConPTY's repaints.
 */
function guardTopContinuation(terminal: ConptyTerminal, after: InternalBuffer): boolean {
  const top = after.lines.get(after.ybase);
  if (!isWrapped(top) || after.ybase <= 0) return false;
  // A narrow grid can wrap the line over several visible rows; move all of
  // them, or the guard would split the line between scrollback and viewport.
  let count = 1;
  while (count < terminal.rows && isWrapped(after.lines.get(after.ybase + count))) count += 1;
  // If the line fills the whole viewport we cannot tell where it ends.
  if (count >= terminal.rows) return false;
  // The cursor must stay on a row that remains in the viewport.
  if (after.y < count) return false;
  const service = bufferService(terminal);
  const normal = service?.buffers?.normal;
  const scroll = service?.scroll;
  if (!service || !normal || normal !== after || typeof scroll !== "function") return false;
  const splice = normal.lines.splice;
  if (typeof splice !== "function" || typeof normal.getNullCell !== "function") return false;
  const lines = normal.lines;
  const lengthBefore = lines.length;
  const savedY = normal.savedY;
  const ybase = normal.ybase;
  // Copies of the continuation rows we are about to move into the scrollback.
  // They stand in for the fragment ConPTY is expected to repaint, and with no
  // blank cells they cannot leave gaps behind if that repaint is coalesced
  // away or lands after another resize pushed the rows into the scrollback.
  const copies: InternalLine[] = [];
  for (let row = 0; row < count; row += 1) {
    const line = lines.get(ybase + row);
    if (!line || typeof line.clone !== "function") {
      copies.length = 0;
      break;
    }
    const copy = line.clone();
    copy.isWrapped = false;
    copies.push(copy);
  }
  for (let moved = 0; moved < count; moved += 1) scroll(normal.getNullCell());
  const trimmed = lengthBefore + count - lines.length;
  const bottom = normal.ybase + terminal.rows;
  const blanks: unknown[] = [];
  for (let row = bottom - count; row < bottom; row += 1) blanks.push(lines.get(row));
  if (blanks.length !== count) return true;
  splice.call(lines, bottom - count, count);
  splice.call(lines, normal.ybase, 0, ...(copies.length === count ? copies : blanks));
  if (savedY !== undefined && normal.savedY !== undefined) {
    normal.savedY = Math.max(savedY - trimmed + (savedY >= ybase + count ? count : 0), 0);
  }
  return true;
}
