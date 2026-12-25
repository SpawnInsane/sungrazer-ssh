import { parseReleaseNotes, type ReleaseNoteInline } from "./updates";

function inlineNodes(parts: ReleaseNoteInline[]): Node[] {
  return parts.map((part) => {
    if (part.kind === "text") return document.createTextNode(part.value);
    if (part.kind === "code") {
      const code = document.createElement("code");
      code.textContent = part.value;
      return code;
    }
    if (part.kind === "bold") {
      const strong = document.createElement("strong");
      strong.textContent = part.value;
      return strong;
    }
    const link = document.createElement("a");
    link.textContent = part.text;
    link.href = part.href;
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    return link;
  });
}

/** Render release notes as formatted Markdown inside the given container. */
export function renderReleaseNotes(container: HTMLElement, notes: string) {
  const blocks = parseReleaseNotes(notes);
  if (!blocks.length) {
    const paragraph = document.createElement("p");
    paragraph.textContent = "No release notes were published for this release.";
    container.replaceChildren(paragraph);
    return;
  }
  const nodes: Node[] = [];
  for (const block of blocks) {
    if (block.kind === "list") {
      const list = document.createElement(block.ordered ? "ol" : "ul");
      for (const item of block.items) {
        const entry = document.createElement("li");
        entry.append(...inlineNodes(item));
        list.append(entry);
      }
      nodes.push(list);
      continue;
    }
    const tag = block.kind === "heading" ? `h${Math.min(6, block.level + 3)}` : "p";
    const element = document.createElement(tag);
    element.append(...inlineNodes(block.content));
    nodes.push(element);
  }
  container.replaceChildren(...nodes);
}
