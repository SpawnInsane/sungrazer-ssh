import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { buildHeaders, wrapLiveRoadmap } from "./build.mjs";

const ROOT = dirname(fileURLToPath(import.meta.url));
const SITE_ROOT = join(ROOT, "..", "site");

const html = wrapLiveRoadmap("<p>Static roadmap snapshot</p>");
assert.ok(html.includes('class="roadmap-live" data-roadmap-live'));
assert.ok(html.includes('data-roadmap-live-status role="status" aria-live="polite"'));
assert.ok(html.includes("Showing the published snapshot while the live roadmap loads."));
assert.ok(html.includes('data-roadmap-live-view hidden'));
assert.ok(html.includes('data-roadmap-fallback'));
assert.ok(html.includes("<p>Static roadmap snapshot</p>"));
assert.equal(html.includes("<script"), false, "wrapper must not inject markup or scripts");

const headers = buildHeaders();
assert.match(headers, /connect-src 'self' https:\/\/roadmap\.sungrazer\.dev https:\/\/context7\.com;/);
assert.match(headers, /script-src 'self' https:\/\/context7\.com;/);
assert.match(headers, /Strict-Transport-Security: max-age=31536000; includeSubDomains/);

// Both sites load the same client file; the docs build copies this exact source.
assert.ok(existsSync(join(SITE_ROOT, "roadmap-live.js")), "shared live roadmap client is missing");
assert.ok(existsSync(join(ROOT, "assets", "roadmap-live.css")), "docs roadmap styles are missing");
const client = readFileSync(join(SITE_ROOT, "roadmap-live.js"), "utf8");
assert.equal(/innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(/.test(client), false);
assert.ok(client.includes('export const ENDPOINT = "https://roadmap.sungrazer.dev/v1/roadmap"'));
assert.ok(client.includes("export const REFRESH_MS = 5 * 60 * 1000"));

console.log("docs-site live roadmap tests passed");
