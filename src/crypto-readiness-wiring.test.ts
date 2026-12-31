import { describe, expect, it } from "vitest";
import indexHtml from "../index.html?raw";

describe("cryptographic readiness dialog wiring", () => {
  it("puts the Tools trigger beside the readiness modal that hosts the dashboard root", () => {
    const start = indexHtml.indexOf('id="tools-menu"');
    expect(start).toBeGreaterThan(-1);
    const tools = indexHtml.slice(start, indexHtml.indexOf("</details>", start));
    expect(tools).toContain('id="open-crypto-readiness"');
    expect(tools).toContain("Cryptographic readiness");

    expect(indexHtml).toMatch(/<dialog id="crypto-readiness-dialog"[^>]*aria-labelledby="crypto-readiness-title"/);
    expect(indexHtml).toContain('<h2 id="crypto-readiness-title">Cryptographic readiness</h2>');
    expect(indexHtml).toContain('<div id="crypto-readiness-root"></div>');
    expect(indexHtml).toContain('data-dismiss="crypto-readiness-dialog"');
  });

  it("offers the per-device server authentication policy next to key exchange", () => {
    expect(indexHtml).toContain('<select name="keyExchange" id="key-exchange">');
    expect(indexHtml).toContain('<select name="hostKeyPolicy" id="host-key-policy">');
    const start = indexHtml.indexOf('name="hostKeyPolicy"');
    const select = indexHtml.slice(start, indexHtml.indexOf("</select>", start));
    const values = [...select.matchAll(/<option value="([^"]+)">/g)].map((match) => match[1]);
    expect(values).toEqual(["default", "post-quantum", "post-quantum-only"]);
    expect(select).toContain('<option value="default">OpenSSH default</option>');
    expect(select).toContain('<option value="post-quantum">Post-quantum preferred</option>');
    expect(select).toContain('<option value="post-quantum-only">Post-quantum only</option>');

    const hintStart = indexHtml.indexOf('id="host-key-policy-hint"');
    expect(hintStart).toBeGreaterThan(-1);
    const hint = indexHtml.slice(hintStart, indexHtml.indexOf("</p>", hintStart));
    expect(hint).toMatch(/ML-DSA composite host signatures/);
    expect(hint).toMatch(/post-quantum preferred prefers/i);
    expect(hint).toMatch(/post-quantum only requires/i);
    expect(hint).toMatch(/does not change how you log in/i);
  });
});
