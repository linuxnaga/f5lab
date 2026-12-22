import { readFileSync } from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import { frame, watchErrors } from "./helpers";

// The app on its own, opened from the disk with the CDN cut off: the built-in styles and icons have to do.
const FILE = pathToFileURL(path.resolve(__dirname, "../../blastboard/index.html")).href;
async function open(page: Page, url = FILE) {
  const seen = watchErrors(page), errors = { filter: () => seen.filter((e) => !/Failed to load resource/.test(e)) };   // the CDN is cut off on purpose
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.route(/^https?:/, (r) => r.abort());
  await page.goto(url);
  return errors;
}
const node = (p: Page, name: string) => p.locator(".bb-node").filter({ has: p.locator(".sr-only", { hasText: new RegExp(`^${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")},`) }) });
const paste = async (p: Page, text: string) => { await p.locator("#paste").fill(text); await p.getByRole("button", { name: "Add", exact: true }).click(); };
const accessible = async (p: Page) => {
  const r = await new AxeBuilder({ page: p }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
  expect(r.violations.filter((v) => ["serious", "critical"].includes(v.impact ?? "")).map((v) => `${v.id}: ${v.nodes.slice(0, 4).map((n) => n.target).join(" ; ")}`)).toEqual([]);
};
async function outage(page: Page) {
  await page.getByRole("button", { name: /^Checkout 502 outage/ }).click();
  for (let i = 0; i < 3; i++) await page.getByRole("button", { name: "Next observation" }).click();
  await expect(page.locator("#kTotal")).toHaveText("6");
}
const saved = async (page: Page, button: RegExp) => { await page.locator("#menu > summary").click(); const d = page.waitForEvent("download"); await page.getByRole("button", { name: button }).click(); const f = await d, to = test.info().outputPath(f.suggestedFilename()); await f.saveAs(to); return to; };

test("a sample incident step by step, its evidence and root cause candidates", async ({ page }) => {
  const errors = await open(page);
  await accessible(page);
  await outage(page);
  expect(await page.locator("i[data-lucide]").count(), "every icon is drawn").toBe(0);
  await expect(page.locator("#kDown")).toHaveText("2");
  await node(page, "10.1.20.11:8080").click();
  await expect(page.locator("#drawer")).toContainText("marked down by a monitor");
  await expect(node(page, "10.1.30.40:5432"), "the database is not in this member's blast radius").toHaveClass(/is-dim/);
  await expect(node(page, "vs_checkout_443")).not.toHaveClass(/is-dim/);
  await accessible(page);
  await page.getByRole("button", { name: /^Root cause candidates/ }).click();
  await expect(page.locator("#drawer li").first()).toContainText("10.1.20.11:8080");
  await expect(node(page, "10.1.20.11:8080").locator(".rank")).toHaveText("1");
  await page.locator("#logList button[data-obs]").nth(3).click();
  await expect(node(page, "vs_checkout_443")).toHaveClass(/is-dim/);
  await expect(node(page, "10.1.30.40:5432")).not.toHaveClass(/is-dim/);
  await accessible(page);
  expect(errors.filter()).toEqual([]);
});

test("pastes build the board, which survives a reload; undo, read again and remove", async ({ page }) => {
  const errors = await open(page);
  await page.keyboard.press("ControlOrMeta+k");
  await expect(page.locator("#paste")).toBeFocused();
  // Several lines from the clipboard go straight onto the board.
  await page.evaluate(() => { const d = new DataTransfer(); d.setData("text/plain", "Ltm::Pool: p_web\n  Availability : available\n  Ltm::Pool Member: 10.0.0.1:80\n  Availability : offline"); document.activeElement!.dispatchEvent(new ClipboardEvent("paste", { clipboardData: d, bubbles: true, cancelable: true })); });
  await expect(node(page, "10.0.0.1:80")).toHaveClass(/s-down/);
  await expect(node(page, "p_web")).toHaveClass(/s-down/);
  await paste(page, "10.0.0.9:6379 connection refused <img src=x onerror=alert(1)>");
  await expect(node(page, "10.0.0.9:6379")).toHaveClass(/s-down/);
  await page.reload();
  await expect(page.locator(".bb-node")).toHaveCount(3);
  await expect(page.locator("#logList .bb-obs")).toHaveCount(2);
  await page.locator("#logList summary").nth(1).click();
  await page.getByRole("button", { name: "Remove observation 2" }).click();
  await expect(page.locator(".bb-node")).toHaveCount(2);
  await page.getByRole("button", { name: "Undo", exact: true }).first().click();
  await expect(page.locator(".bb-node")).toHaveCount(3);
  await page.locator("[data-reread]").nth(1).selectOption("kubectl");
  await expect(page.locator(".bb-node")).toHaveCount(2);
  await expect(page.locator("#logList .bb-obs").nth(1)).toContainText("No service, pod or endpoint rows");
  expect(errors.filter()).toEqual([]);
});

test("whiteboard: notes, a node of your own, a link, a status by hand, dragging, pan and zoom", async ({ page }) => {
  const errors = await open(page);
  await outage(page);
  await page.getByRole("button", { name: "Add a hypothesis" }).click();
  await page.getByRole("textbox", { name: "Hypothesis" }).fill("The deploy broke app-01");
  await page.getByRole("button", { name: "Add a node" }).click();
  await page.getByLabel("Name", { exact: true }).fill("Payment gateway");
  await page.getByLabel(/^Address or host name/).fill("pay.example.com");
  await page.getByRole("button", { name: "Add node" }).click();
  await expect(node(page, "Payment gateway")).toBeVisible();
  await page.getByRole("button", { name: "Link two nodes" }).click();
  await node(page, "10.1.20.12:8080").press("Enter");
  await node(page, "Payment gateway").press("Enter");
  await page.locator("#edgeLabel").fill("HTTPS/443");
  await page.locator("#edgeLabel").press("Enter");
  await expect(page.locator("#edges")).toContainText("HTTPS/443");
  await paste(page, "curl: (28) Failed to connect to pay.example.com port 443: Connection timed out");
  await expect(node(page, "Payment gateway"), "a later paste finds the node by its address").toHaveClass(/s-degraded/);
  await node(page, "Payment gateway").press("Enter");
  await page.locator("#drawer").getByRole("button", { name: "Down", exact: true }).click();
  await expect(node(page, "Payment gateway")).toHaveClass(/s-down/);
  await page.keyboard.press("Escape");
  const box = (await node(page, "pool_checkout").boundingBox())!, at = () => page.locator("#world").evaluate((w) => (w as HTMLElement).style.transform);
  await page.mouse.move(box.x + 20, box.y + 20); await page.mouse.down(); await page.mouse.move(box.x + 60, box.y + 100, { steps: 4 }); await page.mouse.up();
  const moved = (await node(page, "pool_checkout").boundingBox())!;
  expect(Math.abs(moved.y - box.y - 80)).toBeLessThan(3);
  await expect(page.locator("#drawer"), "a drag is not a click").toBeHidden();
  const a = await at(); await page.mouse.move(700, 250); await page.mouse.wheel(0, -200); const b = await at(); expect(b).not.toBe(a);
  await page.locator("#canvas").focus(); await page.keyboard.press("f"); expect(await at()).not.toBe(b);
  expect(errors.filter()).toEqual([]);
});

test("a new incident starts empty, and the earlier ones can be opened again", async ({ page }) => {
  const errors = await open(page), list = page.getByLabel("Open an incident"), kept = list.locator("optgroup[label='Your incidents'] option"), fresh = page.getByRole("button", { name: "New incident" }), title = page.getByLabel("Incident title");
  await paste(page, "10.0.0.1:80 connection refused");
  await title.fill("First outage");
  await fresh.click();
  await expect(page.locator(".bb-node")).toHaveCount(0);
  await expect(title).toBeFocused();
  await page.keyboard.type("Second outage");
  await fresh.click();
  await expect(kept, "an empty one is not kept").toHaveCount(1);
  await title.fill("Second outage");
  await paste(page, "10.0.0.2:80 -> 10.0.0.3:80 timeout");
  await page.reload();
  await expect(title).toHaveValue("Second outage");
  await list.selectOption("kept:0");
  await expect(title).toHaveValue("First outage");
  await expect(node(page, "10.0.0.1:80")).toBeVisible();
  await expect(kept).toHaveText(/^Second outage, /);
  // An untouched sample is not kept; your own work is, whatever replaces it.
  await list.selectOption("checkout-502");
  await expect(kept).toHaveCount(2);
  await fresh.click();
  await expect(kept).toHaveCount(2);
  await list.selectOption("kept:1");
  await expect(page.locator(".bb-node")).toHaveCount(2);
  await page.locator("#menu > summary").click();
  await page.getByRole("button", { name: "Delete this incident" }).click();
  await expect(page.locator(".bb-node")).toHaveCount(0);
  await expect(kept).toHaveCount(1);
  await page.locator("#toast").getByRole("button", { name: "Undo" }).click();
  await expect(page.locator(".bb-node")).toHaveCount(2);
  // Without room in the browser nothing is lost.
  await page.evaluate(() => { const set = Storage.prototype.setItem; Storage.prototype.setItem = function (k, v) { if (k === "blastboard.incidents") throw new DOMException("full", "QuotaExceededError"); set.call(this, k, v); }; });
  await fresh.click();
  await expect(page.locator("#toast")).toContainText("no room");
  await expect(page.locator(".bb-node")).toHaveCount(2);
  await accessible(page);
  expect(errors.filter()).toEqual([]);
});

test("redacted exports: snapshot, report and board file", async ({ page }) => {
  const errors = await open(page);
  await outage(page);
  await page.getByRole("switch", { name: "Redact" }).click();
  await expect(page.locator("#nodes")).not.toContainText("10.1.20.11");
  const html = await saved(page, /^Snapshot/), md = readFileSync(await saved(page, /^Incident report/), "utf8"), json = await saved(page, /^Board/);
  for (const text of [md, readFileSync(json, "utf8")]) { expect(text).not.toMatch(/203\.0\.113\.10|10\.1\.20\.1[12]|checkout\.example\.com|demo-token/); expect(text).toContain("host-01.example"); }
  expect(md).toContain("```mermaid\nflowchart LR");
  // The snapshot: opens from the disk, nothing editable, still explorable.
  const other = await page.context().newPage(), also = await open(other, pathToFileURL(html).href);
  await expect(other.locator(".bb-node")).toHaveCount(6);
  await expect(other.locator("#bar")).toBeHidden();
  await expect(other.getByRole("button", { name: "Add a node" })).toBeHidden();
  await node(other, "pool_checkout").click();
  await expect(other.locator("#drawer")).toContainText("Evidence");
  expect(await other.locator("#bb-board").textContent()).not.toMatch(/203\.0\.113\.10|checkout\.example\.com/);
  await accessible(other);
  expect(also.filter()).toEqual([]);
  // The board file goes back in; one that is not a board is refused.
  await page.locator("#impFile").setInputFiles({ name: "x.json", mimeType: "application/json", buffer: Buffer.from('{"a":1}') });
  await expect(page.locator("#toast")).toContainText("not a BlastBoard board");
  await page.locator("#impFile").setInputFiles(json);
  await expect(page.locator("#toast")).toContainText("6 nodes, 4 observations");
  expect(errors.filter()).toEqual([]);
});

test("on a phone everything is within reach", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 780 });
  await open(page);
  await outage(page);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth && document.documentElement.scrollHeight <= innerHeight)).toBe(true);
  await page.getByRole("button", { name: /^Triage log/ }).click();
  await expect(page.locator("#log")).toBeVisible();
  await page.getByRole("button", { name: "Close the triage log" }).click();
  await node(page, "pool_checkout").press("Enter");
  await expect(page.locator("#drawer")).toBeVisible();
  await accessible(page);
});

test("as a tab of the toolkit", async ({ page }) => {
  const errors = watchErrors(page);
  await page.goto("/blast");
  const f = frame(page, "BlastBoard");
  await f.getByRole("button", { name: /^Kubernetes service mesh latency/ }).click();
  await expect(f.locator(".bb-node")).toHaveCount(3);
  await f.locator("#canvas").focus();
  await page.keyboard.press("ControlOrMeta+k");
  await expect(f.locator("#paste")).toBeFocused();
  await page.keyboard.press("ControlOrMeta+k");
  await expect(page.getByRole("dialog"), "the second press is the toolkit's").toBeVisible();
  expect(errors).toEqual([]);
});
