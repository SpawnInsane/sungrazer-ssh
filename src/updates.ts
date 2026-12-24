export interface UpdateInfo {
  tag: string;
  name: string;
  url: string;
  publishedAt: string | null;
  notes: string;
  prerelease: boolean;
}

export interface UpdatePreferences {
  /** Check GitHub for a newer release when the app starts. */
  auto: boolean;
  /** Offer pre-release and release-candidate versions as updates. */
  prereleases: boolean;
}

export function defaultUpdatePreferences(): UpdatePreferences {
  return { auto: true, prereleases: false };
}

export function parseUpdatePreferences(raw: string | null): UpdatePreferences {
  if (!raw) return defaultUpdatePreferences();
  try {
    const value = JSON.parse(raw) as Partial<UpdatePreferences> | null;
    if (typeof value !== "object" || value === null) return defaultUpdatePreferences();
    return { auto: value.auto !== false, prereleases: value.prereleases === true };
  } catch {
    return defaultUpdatePreferences();
  }
}

export function describeUpdate(info: UpdateInfo | null, current: string): string {
  if (!info) return `Sungrazer SSH is up to date (${current}).`;
  return `Update available: ${info.tag} (installed ${current})${info.prerelease ? " — pre-release" : ""}.`;
}

/**
 * Remove HTML comments until the text stops changing.
 *
 * A single `.replace()` is not enough. Deleting one comment can concatenate the
 * surrounding text into a new `<!--…-->`, so the span reappears in the output.
 * Repeating until the string is stable closes that gap
 * (CodeQL js/incomplete-multi-character-sanitization).
 */
export function stripHtmlComments(input: string): string {
  let text = input;
  let previous: string;
  do {
    previous = text;
    text = text.replace(/<!--[\s\S]*?-->/g, "");
  } while (text !== previous);
  return text;
}

const GENERATED_NOTE_HEADINGS = ["## What's Changed", "## New Contributors"];

/**
 * Keep only the notes written for the release. GitHub appends a commit list and
 * a full-changelog link when the release is created; the release page button
 * already opens that page, so drop those generated sections.
 */
function authoredReleaseNotes(text: string): string {
  const lines = text.split("\n");
  const generated = lines.findIndex((line) => {
    const heading = line.trim();
    return GENERATED_NOTE_HEADINGS.includes(heading) || heading.startsWith("**Full Changelog**:");
  });
  return (generated < 0 ? lines : lines.slice(0, generated)).join("\n").trimEnd();
}

/** Release notes arrive as Markdown; normalize them to clean Markdown lines. */
export function formatReleaseNotes(notes: string): string {
  return authoredReleaseNotes(stripHtmlComments(notes)
    .replace(/\r\n?/g, "\n")
    .replace(/[ \t]+\n/g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim());
}

export type ReleaseNoteInline =
  | { kind: "text"; value: string }
  | { kind: "bold"; value: string }
  | { kind: "code"; value: string }
  | { kind: "link"; text: string; href: string };

export type ReleaseNoteBlock =
  | { kind: "heading"; level: number; content: ReleaseNoteInline[] }
  | { kind: "paragraph"; content: ReleaseNoteInline[] }
  | { kind: "list"; ordered: boolean; items: ReleaseNoteInline[][] };

const RELEASE_INLINE = /`([^`\n]+)`|\*\*([^*\n]+)\*\*|\[([^\]\n]+)\]\((https?:\/\/[^\s)]+)\)/g;

function parseInline(text: string): ReleaseNoteInline[] {
  const parts: ReleaseNoteInline[] = [];
  let last = 0;
  for (const match of text.matchAll(RELEASE_INLINE)) {
    const index = match.index ?? 0;
    if (index > last) parts.push({ kind: "text", value: text.slice(last, index) });
    if (match[1] !== undefined) parts.push({ kind: "code", value: match[1] });
    else if (match[2] !== undefined) parts.push({ kind: "bold", value: match[2] });
    else if (match[3] !== undefined && match[4] !== undefined) {
      parts.push({ kind: "link", text: match[3], href: match[4] });
    }
    last = index + match[0].length;
  }
  if (last < text.length) parts.push({ kind: "text", value: text.slice(last) });
  return parts;
}

/** Parse the authored release notes into blocks for safe rendering. */
export function parseReleaseNotes(notes: string): ReleaseNoteBlock[] {
  const text = formatReleaseNotes(notes);
  if (!text) return [];
  const blocks: ReleaseNoteBlock[] = [];
  let paragraph: string[] = [];
  let list: { ordered: boolean; items: string[] } | null = null;

  const flushParagraph = () => {
    if (!paragraph.length) return;
    blocks.push({ kind: "paragraph", content: parseInline(paragraph.join(" ")) });
    paragraph = [];
  };
  const flushList = () => {
    if (!list) return;
    blocks.push({
      kind: "list",
      ordered: list.ordered,
      items: list.items.map(parseInline),
    });
    list = null;
  };

  for (const line of text.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed) {
      flushParagraph();
      flushList();
      continue;
    }
    const heading = /^(#{1,6})\s+(.*)$/.exec(trimmed);
    if (heading) {
      flushParagraph();
      flushList();
      blocks.push({ kind: "heading", level: heading[1].length, content: parseInline(heading[2]) });
      continue;
    }
    const bullet = /^[-*+]\s+(.*)$/.exec(trimmed);
    const numbered = /^\d+[.)]\s+(.*)$/.exec(trimmed);
    if (bullet || numbered) {
      flushParagraph();
      const ordered = !bullet;
      if (list && list.ordered !== ordered) flushList();
      if (!list) list = { ordered, items: [] };
      list.items.push((bullet ?? numbered)![1]);
      continue;
    }
    if (list) flushList();
    paragraph.push(trimmed);
  }
  flushParagraph();
  flushList();
  return blocks;
}

/** Turn downloaded byte counts into a progress percentage and status line. */
export function downloadProgress(received: number, total: number | null | undefined): { percent: number | null; text: string } {
  const bytes = Math.max(0, received);
  if (!total || total <= 0) {
    return { percent: null, text: `Downloading… ${(bytes / (1024 * 1024)).toFixed(1)} MB` };
  }
  const percent = Math.min(100, Math.round((bytes / total) * 100));
  return { percent, text: `Downloading… ${percent}%` };
}

export function publishedLabel(value: string | null): string {
  if (!value) return "";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "";
  return `Published ${date.toISOString().slice(0, 10)}`;
}

/** The repository's release pages; `open_release_page` accepts these URLs. */
export const RELEASES_PAGE = "https://github.com/SpawnInsane/sungrazer-ssh/releases";

/**
 * The page the "Release page" button opens: the available update's page, or —
 * when the app is up to date and there is no update — the installed version's
 * own release page, so the button is never a dead end.
 */
export function releasePageUrl(info: UpdateInfo | null, current: string): string {
  if (info) return info.url;
  const tag = current.startsWith("v") ? current : `v${current}`;
  return `${RELEASES_PAGE}/tag/${tag}`;
}
