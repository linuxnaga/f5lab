import { expect, type FrameLocator, type Page } from "@playwright/test";
import fs from "node:fs";
import path from "node:path";

// Samples from the tools' own sources, so the tests use the same configs the unit tests do.
const tools = path.resolve(__dirname, "../tools");
const load = (files: string[], name: string): unknown =>
  (0, eval)(`(() => { ${files.map((f) => fs.readFileSync(path.join(tools, f), "utf8")).join("\n").replace(/^const /gm, "var ")}\n; return ${name}; })()`);
type Sample = { name: string; text: string };
export const LTM = load(["ltm-viewer/samples.js"], "SAMPLES") as Sample[];
export const STATE = load(["shared/state-sample.js"], "STATE_SAMPLE") as string;
export const HA = load(["ha-check/samples.js"], "HA_SAMPLES") as { a: string; b: string }[];

/** The frame of a tool tab, found by its title. */
export const frame = (page: Page, title: string): FrameLocator => page.frameLocator(`iframe[title="${title}"]`);

/** Collects page errors and console errors, from the shell and every tool frame. */
export function watchErrors(page: Page): string[] {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(`pageerror: ${e.message}`));
  page.on("console", (m) => { if (m.type() === "error") errors.push(`console: ${m.text()}`); });
  return errors;
}

/** Drops files on the Start page through its file input. */
export async function dropOnStart(page: Page, files: { name: string; text: string }[]) {
  await page.goto("/");
  await page.locator('section[aria-label="Open a file"] input[type="file"]').setInputFiles(files.map((f) => ({ name: f.name, mimeType: "text/plain", buffer: Buffer.from(f.text) })));
}

export async function toolReady(page: Page, title: string) {
  const f = frame(page, title);
  await expect(f.locator("body")).toBeVisible();
  return f;
}

// The DNS sample needs the GTM sample it is built on, so it comes through the tool's own bundle.
// eslint-disable-next-line @typescript-eslint/no-require-imports
const dnsScript = require(path.join(tools, "dns-path/build.js")).script as () => string;
export const DNS = ((0, eval)(`(() => { ${dnsScript()}\n; return DNS_SAMPLES; })()`) as { gtm: string; units: { name: string; text: string; state: string }[] }[])[0];
