import { describe, expect, it } from "vitest";
import { escapeHtml, isSafeMarkdownUrl, renderMarkdownHtml } from "./markdown";

describe("markdown renderer", () => {
  it("escapes raw HTML and script-like text", () => {
    const html = renderMarkdownHtml('<script>alert("x")</script> and <img src=x onerror=1>');
    expect(html).not.toContain("<script");
    expect(html).not.toContain("<img");
    expect(html).toContain("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;");
    expect(escapeHtml(`<&>"'`)).toBe("&lt;&amp;&gt;&quot;&#39;");
  });

  it("renders paragraphs with line breaks", () => {
    expect(renderMarkdownHtml("Hello there.")).toBe("<p>Hello there.</p>");
    expect(renderMarkdownHtml("line one\nline two")).toBe("<p>line one<br>line two</p>");
    expect(renderMarkdownHtml("first\n\nsecond")).toBe("<p>first</p><p>second</p>");
  });

  it("renders headings and horizontal rules", () => {
    expect(renderMarkdownHtml("# Title\n\n## Section\n\n### Sub")).toBe(
      "<h1>Title</h1><h2>Section</h2><h3>Sub</h3>",
    );
    expect(renderMarkdownHtml("above\n\n---\n\nbelow")).toBe("<p>above</p><hr><p>below</p>");
  });

  it("renders emphasis, strikethrough and inline code", () => {
    expect(
      renderMarkdownHtml("**bold** and *em* and _em2_ and ~~gone~~ and `code <x>`"),
    ).toBe(
      "<p><strong>bold</strong> and <em>em</em> and <em>em2</em> and <del>gone</del> and <code>code &lt;x&gt;</code></p>",
    );
    expect(renderMarkdownHtml("snake_case_name stays plain")).toBe(
      "<p>snake_case_name stays plain</p>",
    );
    expect(renderMarkdownHtml("**unclosed")).toBe("<p>**unclosed</p>");
  });

  it("renders fenced code blocks without interpreting markdown inside", () => {
    expect(renderMarkdownHtml("```bash\nshow version\n**not bold** <tag>\n```")).toBe(
      '<pre><code class="language-bash">show version\n**not bold** &lt;tag&gt;</code></pre>',
    );
    expect(renderMarkdownHtml("~~~\nplain\n~~~")).toBe("<pre><code>plain</code></pre>");
    expect(renderMarkdownHtml("```\nunclosed fence")).toBe(
      "<pre><code>unclosed fence</code></pre>",
    );
    expect(renderMarkdownHtml("```weird lang!!\ncode\n```")).toBe(
      '<pre><code class="language-weird">code</code></pre>',
    );
  });

  it("renders unordered, ordered and nested lists", () => {
    expect(renderMarkdownHtml("- one\n- **two**")).toBe(
      "<ul><li>one</li><li><strong>two</strong></li></ul>",
    );
    expect(renderMarkdownHtml("1. first\n2. second")).toBe("<ol><li>first</li><li>second</li></ol>");
    expect(renderMarkdownHtml("3. third\n4. fourth")).toBe(
      '<ol start="3"><li>third</li><li>fourth</li></ol>',
    );
    expect(renderMarkdownHtml("- parent\n  - child\n  - child two")).toBe(
      "<ul><li>parent<ul><li>child</li><li>child two</li></ul></li></ul>",
    );
  });

  it("renders blockquotes and tables", () => {
    expect(renderMarkdownHtml("> quoted **text**")).toBe(
      "<blockquote><p>quoted <strong>text</strong></p></blockquote>",
    );
    expect(
      renderMarkdownHtml("| Name | Value |\n| --- | :---: |\n| one | **two** |\n| only |"),
    ).toBe(
      "<table><thead><tr><th>Name</th><th>Value</th></tr></thead><tbody><tr><td>one</td><td><strong>two</strong></td></tr><tr><td>only</td><td></td></tr></tbody></table>",
    );
  });

  it("renders links as safe external anchors and rejects other schemes", () => {
    expect(renderMarkdownHtml("[docs](https://docs.sungrazer.dev/agent)")).toBe(
      '<p><a href="https://docs.sungrazer.dev/agent" data-agent-link="1" rel="noopener noreferrer">docs</a></p>',
    );
    expect(renderMarkdownHtml("<https://example.com/a?b=1>")).toBe(
      '<p><a href="https://example.com/a?b=1" data-agent-link="1" rel="noopener noreferrer">https://example.com/a?b=1</a></p>',
    );
    for (const bad of [
      "[x](javascript:alert(1))",
      "[x](data:text/html,hi)",
      "[x](file:///etc/passwd)",
      "[x](/relative/path)",
      '[x](https://example.com/"onmouseover="x)',
    ]) {
      const html = renderMarkdownHtml(bad);
      expect(html).not.toContain("<a ");
      expect(html).not.toContain("data-agent-link");
    }
    expect(isSafeMarkdownUrl("https://example.com")).toBe(true);
    expect(isSafeMarkdownUrl("http://127.0.0.1:8080/x")).toBe(true);
    expect(isSafeMarkdownUrl("javascript:alert(1)")).toBe(false);
    expect(isSafeMarkdownUrl("https://example.com/a b")).toBe(false);
  });

  it("renders images as links instead of loading them", () => {
    const html = renderMarkdownHtml("![diagram](https://example.com/diagram.png)");
    expect(html).not.toContain("<img");
    expect(html).toBe(
      '<p><a href="https://example.com/diagram.png" data-agent-link="1" rel="noopener noreferrer">Image: diagram</a></p>',
    );
    expect(renderMarkdownHtml("![alt](javascript:alert(1))")).not.toContain("<a ");
  });

  it("escapes HTML inside link labels and code spans", () => {
    const html = renderMarkdownHtml("[**<svg/onload=1>**](https://example.com)");
    expect(html).not.toContain("<svg");
    expect(html).toContain("&lt;svg/onload=1&gt;");
    expect(renderMarkdownHtml("`<b>`")).toBe("<p><code>&lt;b&gt;</code></p>");
  });

  it("handles escaped markdown characters and mixed blocks", () => {
    expect(renderMarkdownHtml("\\*not italic\\*")).toBe("<p>*not italic*</p>");
    expect(renderMarkdownHtml("# Heading\n\nParagraph with `code`\n\n- item one\n- item two")).toBe(
      "<h1>Heading</h1><p>Paragraph with <code>code</code></p><ul><li>item one</li><li>item two</li></ul>",
    );
  });
});
