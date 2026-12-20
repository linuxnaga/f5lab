import { readFileSync } from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import { frame, watchErrors } from "./helpers";

// The app on its own, opened from the disk as people will. The CDN is cut off unless a test says otherwise:
// the built-in styles and icons have to be enough.
const FILE = pathToFileURL(path.resolve(__dirname, "../../chronopacket/index.html")).href;
async function open(page: Page) {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  await page.emulateMedia({ reducedMotion: "reduce" }); // colors are checked at rest, not during a fade
  await page.route(/^https?:/, (r) => r.abort());
  await page.goto(FILE);
  return errors;
}
const clock = (p: Page) => p.locator("#clock");
const hit = (p: Page) => p.locator("#cfCode .allow, #cfCode .block, #cfCode .warn").first();
const accessible = async (p: Page) => {
  const r = await new AxeBuilder({ page: p }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
  expect(r.violations.filter((v) => ["serious", "critical"].includes(v.impact ?? "")).map((v) => `${v.id}: ${v.nodes.slice(0, 4).map((n) => n.target).join(" ; ")}`)).toEqual([]);
};

test("from the disk without a network: three incidents, each with its cause", async ({ page }) => {
  const errors = await open(page);
  await expect(page.getByLabel("Incident", { exact: true }).locator("option")).toHaveCount(3);
  expect(await page.locator("i[data-lucide]").count(), "every icon is drawn").toBe(0);
  for (const [id, line, tag] of [["tls-mtls-reset", "peer-cert-mode require", "TLS_ALERT"], ["waf-false-positive", "id:100213", "RULE_MATCH"], ["snat-asymmetric", "pool /Common/pool_reports", ""]]) {
    await page.getByLabel("Incident", { exact: true }).selectOption(id);
    await page.getByRole("button", { name: "Jump to next error" }).click();
    await expect(hit(page)).toContainText(line);
    await expect(hit(page)).toHaveClass(/block/);
    await expect(hit(page).locator(".tx")).toBeInViewport();
    if (tag) await expect(page.locator("#chain")).toContainText(`Log [${tag}]`);
    await accessible(page);
  }
  expect(await page.evaluate(() => document.documentElement.scrollHeight - innerHeight), "the page itself does not scroll").toBeLessThanOrEqual(0);
  expect(errors).toEqual([]);
});

test("time travel: keys, clicks, dragging, playing at two speeds, and the end", async ({ page }) => {
  await open(page);
  const head = page.getByRole("slider", { name: "Timeline playhead" });
  await page.keyboard.press("ArrowRight");
  await expect(clock(page)).toHaveText("+0.18 ms");
  await page.keyboard.press("ArrowLeft");
  await expect(clock(page)).toHaveText("+0.00 ms");
  await page.getByRole("button", { name: /Go to packet 22/ }).click();
  await expect(clock(page)).toHaveText("+113.89 ms");
  await expect(page.locator(".cp-row.is-now")).toContainText("certificate required");
  expect(await page.locator(".cp-row.is-future").count()).toBe(1);
  await expect(page.locator("#insp")).toContainText("Certificate required (116)");
  await page.keyboard.press("Space"); // after a mouse click, Space plays
  await expect(page.getByRole("button", { name: "Pause" })).toBeVisible();
  await expect(clock(page)).toHaveText("+113.95 ms", { timeout: 8000 });
  await expect(page.getByRole("button", { name: "Play", exact: true })).toBeVisible();
  await page.getByLabel("Speed").selectOption("2");
  await page.getByRole("button", { name: "Play", exact: true }).click();
  await expect.poll(async () => Number(await head.getAttribute("aria-valuenow")), { timeout: 8000 }).toBeGreaterThan(5);
  await page.keyboard.press("Space");
  const still = await clock(page).textContent();
  await page.waitForTimeout(250);
  await expect(clock(page)).toHaveText(still!);
  const b = (await head.boundingBox())!;
  await page.mouse.move(b.x + 20, b.y + 20);
  await page.mouse.down();
  await page.mouse.move(b.x + b.width - 4, b.y + 20, { steps: 5 });
  await page.mouse.up();
  await expect(clock(page)).toHaveText("+113.95 ms");
  await page.getByLabel("True-to-scale time").check();
  await page.getByRole("button", { name: "Step backward" }).click();
  await expect(clock(page)).toHaveText("+113.93 ms");
  await head.focus();
  await page.keyboard.press("Home");
  await expect(head).toHaveAttribute("aria-valuetext", /packet 1: Client opens/);
});

test("the config follows the playhead: version badge, inline diff, and only lines in force", async ({ page }) => {
  await open(page);
  await page.getByLabel("Incident", { exact: true }).selectOption("waf-false-positive");
  await expect(page.locator("#cfBadge")).toHaveText("v1");
  await expect(page.getByRole("button", { name: "Inline diff" })).toBeDisabled();
  await page.getByRole("button", { name: /Go to packet 12/ }).click();
  await expect(page.locator("#cfBadge")).toHaveText("v1 → v2");
  await page.getByRole("button", { name: "Inline diff" }).click();
  await expect(page.locator("#cfCode .del").filter({ hasText: "id:100212" })).toBeVisible();
  await expect(page.locator("#cfCode .add.block")).toContainText("id:100213");
  await page.getByRole("button", { name: /Go to packet 7/ }).click();
  await expect(page.locator("#cfBadge")).toHaveText("v1");
  await expect(page.locator("#cfCode")).not.toContainText("100213");
});

test("logs: near the playhead, the skew, and copying a line", async ({ page, context }) => {
  await open(page);
  await page.getByLabel("Incident", { exact: true }).selectOption("waf-false-positive");
  await page.getByRole("button", { name: /Near playhead/ }).click();
  await expect(page.locator(".cp-log")).toHaveCount(1);
  await page.getByRole("button", { name: /Near playhead/ }).click();
  await expect(page.locator(".cp-log")).toHaveCount(7);
  await page.getByLabel("Log clock skew").fill("25");
  await expect(page.locator(".cp-log").first()).toContainText("+43.60 ms");
  await page.getByRole("button", { name: "Reset" }).click();
  await expect(page.locator(".cp-log").first()).toContainText("+18.60 ms");
  await context.grantPermissions(["clipboard-read", "clipboard-write"]).catch(() => undefined);
  await page.getByRole("button", { name: "Copy log line 1" }).click();
  await expect(page.locator("#toast")).toContainText(/copied|not allowed/);
});

test("load your own: the example, what is not understood, and files dropped on the boxes", async ({ page }) => {
  const errors = await open(page);
  await page.getByRole("button", { name: "Load your incident" }).click();
  const d = page.getByRole("dialog", { name: "Load your incident" });
  await expect(d.getByRole("button", { name: "Load incident", exact: true })).toBeDisabled();
  await d.getByLabel("Packets", { exact: true }).fill("no packets in here");
  await expect(d.getByText(/No packet was understood/)).toBeVisible();
  await d.getByRole("button", { name: "Fill in an example" }).click();
  await expect(d.getByText("8 packets (text lines)")).toBeVisible();
  await accessible(page);
  await d.getByRole("button", { name: "Load incident", exact: true }).click();
  await page.getByRole("button", { name: "Jump to next error" }).click();
  await expect(page.locator(".cp-row.is-now")).toContainText("429 Too Many Requests");
  await expect(hit(page)).toContainText("orders_limit");
  await expect(page.getByLabel("Incident", { exact: true })).toHaveValue("custom");
  // A real capture file, made by the toolkit's own writer
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  const { script } = require(path.resolve(__dirname, "../tools/pcap-viewer/build.js")) as { script: () => string };
  const pcap = (0, eval)(`(() => { ${script()}\n; return PCAP_SAMPLES[0].make(); })()`) as Uint8Array;
  await page.getByRole("button", { name: "Load your incident" }).click();
  const [pick] = await Promise.all([page.waitForEvent("filechooser"), d.getByRole("button", { name: "Open file" }).first().click()]);
  await pick.setFiles({ name: "shop.pcap", mimeType: "application/octet-stream", buffer: Buffer.from(pcap) });
  await expect(d.getByText("shop.pcap: 172 packets")).toBeVisible();
  for (const l of ["Decision logs", "Config before", "Config after (optional)"]) await d.getByLabel(l, { exact: true }).fill("");
  await d.getByRole("button", { name: "Load incident", exact: true }).click();
  await expect(page.locator(".cp-row")).toHaveCount(172);
  await expect(page.locator("#pkRows")).toContainText("cause: No pool member available");
  expect(errors).toEqual([]);
});

test("anonymize, then export: the file plays alone, asks for nothing and names nobody", async ({ page, context }) => {
  await open(page);
  await page.getByRole("button", { name: "Export playable HTML" }).click();
  await expect(page.getByRole("dialog", { name: "This incident is not anonymized" })).toBeVisible();
  await page.getByRole("button", { name: "Anonymize first" }).click();
  const d = page.getByRole("dialog", { name: "Anonymize incident" });
  await expect(d.getByText(/tokens will be replaced/)).toBeVisible();
  await d.getByLabel(/Find/).fill("acme[-\\w]*");
  await d.getByLabel("Replace with").fill("customer");
  await expect(d.locator("#nCustom")).not.toHaveText("0");
  await accessible(page);
  const [file] = await Promise.all([page.waitForEvent("download"), d.getByRole("button", { name: "Apply" }).click()]);
  await expect(page.getByText("Anonymized", { exact: true })).toBeVisible();
  const html = readFileSync(await file.path(), "utf8"), data = /id="cp-incident">([\s\S]*?)<\/script>/.exec(html)![1];
  expect(data.match(/acme|198\.51\.100|203\.0\.113|10\.14\.|eyJhbG/gi)).toBeNull();
  expect(html).not.toMatch(/<script[^>]+src=|cdn\.jsdelivr\.net\/npm\/[^"]+" integrity/);
  const other = await context.newPage(), asked: string[] = [], errors = watchErrors(other);
  other.on("request", (r) => asked.push(r.url()));
  await other.route("http://replay.test/**", (r) => r.fulfill({ contentType: "text/html", body: html }));
  await other.goto("http://replay.test/incident.html");
  await other.getByRole("button", { name: "Jump to next error" }).click();
  await expect(hit(other)).toContainText("peer-cert-mode require");
  await expect(other.getByRole("button", { name: "Load your incident" })).toBeHidden();
  // It can be handed on again, and the second copy works too.
  const [again] = await Promise.all([other.waitForEvent("download"), other.getByRole("button", { name: "Export playable HTML" }).click()]);
  expect(readFileSync(await again.path(), "utf8")).toBe(html);
  expect(asked).toEqual(["http://replay.test/incident.html"]);
  expect(errors).toEqual([]);
});

test("the summary is a Markdown table of the timeline", async ({ page }) => {
  await open(page);
  const [file] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: /Summary/ }).click()]);
  expect(file.suggestedFilename()).toMatch(/\.md$/);
  expect(readFileSync(await file.path(), "utf8")).toMatch(/## First failure[\s\S]*\| Time \| Source \| What happened \| Config \|/);
});

test("in the toolkit: files from the Start page are ready to load", async ({ page }) => {
  const errors = watchErrors(page);
  await page.goto("/");
  await page.locator('section[aria-label="Open a file"] input[type="file"]').setInputFiles([
    { name: "ltm", mimeType: "text/plain", buffer: Buffer.from("Mar 12 14:03:07 lb01 err tmm[1]: 01010028:3: No members available for pool /Common/pool_web\nMar 12 14:03:08 lb01 err tmm[1]: 01010221:3: Pool /Common/pool_web now has available members\nMar 12 14:03:09 lb01 notice mcpd[1]: 01070638:5: Pool /Common/pool_web member /Common/w:80 monitor status down.\n") },
    { name: "bigip.conf", mimeType: "text/plain", buffer: Buffer.from("ltm pool /Common/pool_web {\n    monitor /Common/http\n}\nltm virtual /Common/v {\n    destination /Common/10.0.0.1:80\n    pool /Common/pool_web\n}\n") },
  ]);
  await page.getByRole("button", { name: "ChronoPacket" }).click();
  await expect(page).toHaveURL(/\/replay$/);
  const f = frame(page, "ChronoPacket");
  await expect(f.getByText("3 log lines (text)")).toBeVisible();
  await expect(f.getByText(/bigip, \d+ lines/)).toBeVisible();
  await f.getByRole("button", { name: "Load incident", exact: true }).click();
  await f.getByRole("button", { name: "Jump to next error" }).click();
  await expect(f.locator("#cfCode .block").first()).toContainText("pool_web");
  expect(errors).toEqual([]);
});

test("phone: one pane at a time, nothing wider than the screen @phone", async ({ page }) => {
  await page.setViewportSize({ width: 412, height: 839 });
  await open(page);
  await page.getByRole("button", { name: "Config", exact: true }).click();
  await page.getByRole("button", { name: "Jump to next error" }).click();
  await expect(hit(page).locator(".tx")).toBeInViewport();
  expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0);
});
