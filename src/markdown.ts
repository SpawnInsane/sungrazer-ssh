/**
 * Small, dependency-free Markdown renderer for AI agent chat replies.
 *
 * Model output is untrusted, so the renderer never passes raw HTML through:
 * every text run is HTML-escaped, generated tags come only from fixed
 * templates, link URLs are restricted to http(s) and every attribute value is
 * escaped. Images are rendered as links (never fetched). The output is safe to
 * assign to a chat bubble via innerHTML.
 */

const ESCAPES: Record<string, string> = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&#39;",
};

export function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (char) => ESCAPES[char] ?? char);
}

/** Only absolute http(s) URLs without whitespace or control characters. */
export function isSafeMarkdownUrl(raw: string): boolean {
  const url = raw.trim();
  if (url.length === 0 || url.length > 2048) return false;
  if (/[\u0000-\u0020\u007f"'<>`]/.test(url)) return false;
  try {
    const parsed = new URL(url);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

interface MarkdownLink {
  label: string;
  url: string;
  end: number;
}

function matchLink(text: string, start: number): MarkdownLink | null {
  if (text[start] !== "[") return null;
  let depth = 0;
  let i = start;
  for (; i < text.length; i += 1) {
    const char = text[i];
    if (char === "\\") {
      i += 1;
      continue;
    }
    if (char === "\n") return null;
    if (char === "[") depth += 1;
    if (char === "]") {
      depth -= 1;
      if (depth === 0) break;
    }
  }
  if (i >= text.length || text[i + 1] !== "(") return null;
  let j = i + 2;
  let parens = 1;
  for (; j < text.length; j += 1) {
    const char = text[j];
    if (char === "\\") {
      j += 1;
      continue;
    }
    if (char === "\n") return null;
    if (char === "(") parens += 1;
    if (char === ")") {
      parens -= 1;
      if (parens === 0) break;
    }
  }
  if (j >= text.length) return null;
  const label = text.slice(start + 1, i);
  let destination = text.slice(i + 2, j).trim();
  const titled = /^(\S+)(?:\s+(?:"[^"]*"|'[^']*'|\([^)]*\)))?$/.exec(destination);
  if (titled) destination = titled[1];
  if (destination.startsWith("<") && destination.endsWith(">")) {
    destination = destination.slice(1, -1).trim();
  }
  return { label, url: destination, end: j + 1 };
}

function closingMarker(text: string, from: number, marker: string): number {
  let index = text.indexOf(marker, from);
  while (index !== -1) {
    const escaped = index > 0 && text[index - 1] === "\\";
    const breaks = text.slice(from - marker.length, index).includes("\n\n");
    if (!escaped && !breaks) return index;
    index = text.indexOf(marker, index + 1);
  }
  return -1;
}

function closingItalic(text: string, from: number, marker: string): number {
  for (let i = from; i < text.length; i += 1) {
    if (text[i] === "\\") {
      i += 1;
      continue;
    }
    if (text[i] !== marker) continue;
    if (text[i + 1] === marker) {
      i += 1;
      continue;
    }
    if (text.slice(from, i).includes("\n\n")) return -1;
    const next = text[i + 1] ?? "";
    if (marker === "_" && /\w/.test(next)) continue;
    if (i > from) return i;
  }
  return -1;
}

function renderLink(link: MarkdownLink, image: boolean): string {
  const rawLabel = link.label;
  const labelHtml = renderInline(rawLabel);
  if (isSafeMarkdownUrl(link.url)) {
    const text = labelHtml !== "" ? labelHtml : escapeHtml(link.url);
    const prefix = image ? "Image: " : "";
    return `<a href="${escapeHtml(link.url)}" data-agent-link="1" rel="noopener noreferrer">${prefix}${text}</a>`;
  }
  const fallback = `${image ? "!" : ""}[${rawLabel}](${link.url})`;
  return escapeHtml(fallback);
}

function renderInline(text: string): string {
  let out = "";
  let i = 0;
  const special = /[\\`[<!*_~]/;
  while (i < text.length) {
    const char = text[i];

    if (char === "\\" && i + 1 < text.length && /[\\`*_{}[\]()#+\-.!~>|<]/.test(text[i + 1])) {
      out += escapeHtml(text[i + 1]);
      i += 2;
      continue;
    }

    if (char === "`") {
      let run = 1;
      while (i + run < text.length && text[i + run] === "`") run += 1;
      const fence = "`".repeat(run);
      const end = text.indexOf(fence, i + run);
      if (end !== -1) {
        let content = text.slice(i + run, end).replace(/\n/g, " ");
        if (
          content.length > 1 &&
          content.startsWith(" ") &&
          content.endsWith(" ") &&
          content.trim() !== ""
        ) {
          content = content.slice(1, -1);
        }
        out += `<code>${escapeHtml(content)}</code>`;
        i = end + run;
        continue;
      }
      out += escapeHtml(fence);
      i += run;
      continue;
    }

    if (char === "!" && text[i + 1] === "[") {
      const link = matchLink(text, i + 1);
      if (link) {
        out += renderLink(link, true);
        i = link.end;
        continue;
      }
    }

    if (char === "[") {
      const link = matchLink(text, i);
      if (link) {
        out += renderLink(link, false);
        i = link.end;
        continue;
      }
    }

    if (char === "<") {
      const auto = /^<(https?:\/\/[^\s<>]+)>/i.exec(text.slice(i));
      if (auto && isSafeMarkdownUrl(auto[1])) {
        const url = auto[1];
        out += `<a href="${escapeHtml(url)}" data-agent-link="1" rel="noopener noreferrer">${escapeHtml(url)}</a>`;
        i += auto[0].length;
        continue;
      }
      out += "&lt;";
      i += 1;
      continue;
    }

    if (char === "*" || char === "_" || char === "~") {
      const double = char + char;
      if (text.startsWith(double, i)) {
        const close = closingMarker(text, i + 2, double);
        if (close !== -1) {
          const inner = text.slice(i + 2, close);
          const intraword = char === "_" && /\w/.test(text[i - 1] ?? "") && /\w/.test(text[i + 2] ?? "");
          if (inner.trim() !== "" && !intraword) {
            const tag = char === "~" ? "del" : "strong";
            out += `<${tag}>${renderInline(inner)}</${tag}>`;
            i = close + 2;
            continue;
          }
        }
      }
      if (char === "*" || char === "_") {
        const next = text[i + 1] ?? "";
        const previous = text[i - 1] ?? "";
        const intraword = char === "_" && /\w/.test(previous) && /\w/.test(next);
        if (next !== "" && !/\s/.test(next) && !intraword) {
          const close = closingItalic(text, i + 1, char);
          if (close !== -1) {
            const inner = text.slice(i + 1, close);
            if (inner.trim() !== "") {
              out += `<em>${renderInline(inner)}</em>`;
              i = close + 1;
              continue;
            }
          }
        }
      }
      out += escapeHtml(char);
      i += 1;
      continue;
    }

    const match = special.exec(text.slice(i + 1));
    const next = match ? i + 1 + match.index : text.length;
    out += escapeHtml(text.slice(i, next));
    i = next;
  }
  return out;
}

function splitTableRow(line: string): string[] {
  let trimmed = line.trim();
  if (trimmed.startsWith("|")) trimmed = trimmed.slice(1);
  if (trimmed.endsWith("|") && !trimmed.endsWith("\\|")) trimmed = trimmed.slice(0, -1);
  const cells: string[] = [];
  let current = "";
  for (let i = 0; i < trimmed.length; i += 1) {
    const char = trimmed[i];
    if (char === "\\" && trimmed[i + 1] === "|") {
      current += "|";
      i += 1;
      continue;
    }
    if (char === "|") {
      cells.push(current.trim());
      current = "";
      continue;
    }
    current += char;
  }
  cells.push(current.trim());
  return cells;
}

function isTableSeparator(line: string): boolean {
  if (!line.includes("|") && !line.includes("-")) return false;
  const cells = splitTableRow(line);
  return cells.length > 0 && cells.every((cell) => /^:?-{3,}:?$/.test(cell));
}

const LIST_ITEM = /^(\s*)([-+*]|\d+[.)])\s+(.*)$/;
const FENCE_OPEN = /^ {0,3}(`{3,}|~{3,})\s*([^\s`]*)?.*$/;
const HEADING = /^ {0,3}(#{1,6})\s+(.*)$/;
const QUOTE = /^ {0,3}> ?(.*)$/;

function isHorizontalRule(line: string): boolean {
  return /^ {0,3}([-*_])(?:\s*\1){2,}\s*$/.test(line);
}

function startsBlock(lines: string[], index: number): boolean {
  const line = lines[index];
  if (FENCE_OPEN.test(line) || HEADING.test(line) || QUOTE.test(line)) return true;
  if (isHorizontalRule(line) || LIST_ITEM.test(line)) return true;
  if (
    line.includes("|") &&
    index + 1 < lines.length &&
    isTableSeparator(lines[index + 1]) &&
    splitTableRow(line).length > 0
  ) {
    return true;
  }
  return false;
}

function renderTable(lines: string[], start: number): { html: string; next: number } {
  const header = splitTableRow(lines[start]);
  const width = header.length;
  const rows: string[][] = [];
  let i = start + 2;
  while (i < lines.length && lines[i].trim() !== "" && lines[i].includes("|")) {
    const cells = splitTableRow(lines[i]);
    while (cells.length < width) cells.push("");
    rows.push(cells.slice(0, width));
    i += 1;
  }
  const head = header.map((cell) => `<th>${renderInline(cell)}</th>`).join("");
  const body = rows
    .map((row) => `<tr>${row.map((cell) => `<td>${renderInline(cell)}</td>`).join("")}</tr>`)
    .join("");
  const tbody = body === "" ? "" : `<tbody>${body}</tbody>`;
  return { html: `<table><thead><tr>${head}</tr></thead>${tbody}</table>`, next: i };
}

function renderList(lines: string[], start: number): { html: string; next: number } {
  const first = LIST_ITEM.exec(lines[start])!;
  const baseIndent = first[1].length;
  const ordered = /\d/.test(first[2]);
  const startNumber = ordered ? Number.parseInt(first[2], 10) : 1;
  const items: string[][] = [];
  let current: string[] | null = null;
  let i = start;

  const atLevel = (line: string): RegExpExecArray | null => {
    const match = LIST_ITEM.exec(line);
    return match && match[1].length === baseIndent ? match : null;
  };
  const indentOf = (line: string): number => /^\s*/.exec(line)?.[0].length ?? 0;

  while (i < lines.length) {
    const line = lines[i];
    if (line.trim() === "") {
      let look = i + 1;
      while (look < lines.length && lines[look].trim() === "") look += 1;
      if (look >= lines.length) break;
      const nextIndent = indentOf(lines[look]);
      if (nextIndent > baseIndent && current) {
        current.push("");
        i += 1;
        continue;
      }
      if (atLevel(lines[look])) {
        i = look;
        continue;
      }
      break;
    }
    const match = atLevel(line);
    if (match) {
      current = [match[3]];
      items.push(current);
      i += 1;
      continue;
    }
    if (current && indentOf(line) > baseIndent) {
      const strip = Math.min(indentOf(line), baseIndent + 2);
      current.push(" ".repeat(indentOf(line) - strip) + line.slice(indentOf(line)));
      i += 1;
      continue;
    }
    break;
  }

  const renderedItems = items
    .map((itemLines) => {
      const first = itemLines[0] ?? "";
      const rest = itemLines.slice(1);
      const simple = rest.every((line) => line.trim() === "");
      if (simple) return `<li>${renderInline(first)}</li>`;
      const hasNestedBlocks = rest.some((line, index) => line.trim() !== "" && startsBlock(rest, index));
      if (!hasNestedBlocks) {
        const textLines = itemLines.map((line) => line.trim()).filter((line) => line !== "");
        return `<li>${textLines.map((line) => renderInline(line)).join("<br>")}</li>`;
      }
      let split = 1;
      while (
        split < itemLines.length &&
        (itemLines[split].trim() === "" || !startsBlock(itemLines, split))
      ) {
        split += 1;
      }
      const leading = itemLines
        .slice(0, split)
        .map((line) => line.trim())
        .filter((line) => line !== "");
      const nested = renderBlocks(itemLines.slice(split)).join("");
      return `<li>${leading.map((line) => renderInline(line)).join("<br>")}${nested}</li>`;
    })
    .join("");

  if (ordered) {
    const startAttr = startNumber !== 1 ? ` start="${startNumber}"` : "";
    return { html: `<ol${startAttr}>${renderedItems}</ol>`, next: i };
  }
  return { html: `<ul>${renderedItems}</ul>`, next: i };
}

function renderBlocks(lines: string[]): string[] {
  const out: string[] = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (line.trim() === "") {
      i += 1;
      continue;
    }

    const fence = FENCE_OPEN.exec(line);
    if (fence) {
      const marker = fence[1][0];
      const length = fence[1].length;
      const language = (fence[2] ?? "").toLowerCase().replace(/[^a-z0-9+#._-]/g, "").slice(0, 24);
      const codeLines: string[] = [];
      let j = i + 1;
      while (j < lines.length) {
        const closing = new RegExp(`^ {0,3}${marker === "`" ? "`" : "~"}{${length},}\\s*$`);
        if (closing.test(lines[j])) break;
        codeLines.push(lines[j]);
        j += 1;
      }
      const codeClass = language ? ` class="language-${language}"` : "";
      out.push(`<pre><code${codeClass}>${escapeHtml(codeLines.join("\n"))}</code></pre>`);
      i = j < lines.length ? j + 1 : lines.length;
      continue;
    }

    const heading = HEADING.exec(line);
    if (heading) {
      const level = heading[1].length;
      const content = heading[2].replace(/\s+#+\s*$/, "").trim();
      out.push(`<h${level}>${renderInline(content)}</h${level}>`);
      i += 1;
      continue;
    }

    if (isHorizontalRule(line)) {
      out.push("<hr>");
      i += 1;
      continue;
    }

    if (QUOTE.test(line)) {
      const quoted: string[] = [];
      while (i < lines.length) {
        if (lines[i].trim() === "") {
          if (i + 1 < lines.length && QUOTE.test(lines[i + 1])) {
            quoted.push("");
            i += 1;
            continue;
          }
          break;
        }
        const quote = QUOTE.exec(lines[i]);
        if (!quote) break;
        quoted.push(quote[1]);
        i += 1;
      }
      out.push(`<blockquote>${renderBlocks(quoted).join("")}</blockquote>`);
      continue;
    }

    if (
      line.includes("|") &&
      i + 1 < lines.length &&
      isTableSeparator(lines[i + 1]) &&
      splitTableRow(line).length > 0
    ) {
      const table = renderTable(lines, i);
      out.push(table.html);
      i = table.next;
      continue;
    }

    if (LIST_ITEM.test(line)) {
      const list = renderList(lines, i);
      out.push(list.html);
      i = list.next;
      continue;
    }

    const paragraph: string[] = [];
    while (i < lines.length && lines[i].trim() !== "" && (paragraph.length === 0 || !startsBlock(lines, i))) {
      paragraph.push(lines[i].trim());
      i += 1;
    }
    out.push(`<p>${paragraph.map((part) => renderInline(part)).join("<br>")}</p>`);
  }
  return out;
}

/** Render untrusted Markdown text to a sanitized HTML fragment. */
export function renderMarkdownHtml(source: string): string {
  const normalized = source.replace(/\r\n?/g, "\n").replace(/\u0000/g, "");
  return renderBlocks(normalized.split("\n")).join("");
}
