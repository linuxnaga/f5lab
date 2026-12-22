import { readFileSync } from "node:fs";
import { join } from "node:path";
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page, type Route } from "@playwright/test";
import { watchErrors } from "./helpers";

// The RealityReplay tab with its backend answered here. The page in the frame is the real one, from realityreplay/.
const chunk = (text: string, delay_ms: number) => ({ delay_ms, data_b64: Buffer.from(text).toString("base64") });
const call = (id: string, over: Record<string, unknown>) => ({
  id, matcher: { method: "GET", path: "/api/cart", query: {}, headers: {}, sequence: 1 }, request: { url: "https://shop.example.com/api/cart", headers: [], body_b64: "" },
  started_ms: 0, status: 200, reason: "OK", headers: [["Content-Type", "text/plain"]], ttfb_ms: 400, chunks: [chunk("slow ", 100), chunk("drip", 900)], framing: "content-length",
  declared_length: null, close: false, fault: { kind: "none", after_bytes: null, delay_ms: 0, hang_ms: 30000 }, wire: { retransmits: 0, out_of_order: 0 }, notes: [], ...over,
});
const SESSION = { format: "realityreplay/1", name: "shop", source: "shop.har", mode: "per_endpoint", warnings: [], exchanges: [call("x1", {}), call("x2", { started_ms: 1500, status: 502, reason: "<img src=x onerror=alert(1)>" })] };
const CONFIG = { version: "test", rules: { cookies: "Cookie values" }, samples: [{ id: "s", title: "Shop sample", about: "Two calls" }], port: 9000, api: "/api/realityreplay" };
const STUDIO = readFileSync(join(__dirname, "../../realityreplay/templates/studio.html"), "utf8").replace(/<!--CDN-->[\s\S]*?<!--\/CDN-->/, "").replace("/*CONFIG*/null", JSON.stringify(CONFIG));

type Work = { session: typeof SESSION; port: number };
async function backend(page: Page, o: { me?: unknown; old?: boolean } = {}) {
  const sent: Record<string, Work> = {};
  await page.route(/:8005\/api\//, (route: Route) => {
    const path = new URL(route.request().url()).pathname, json = (body: unknown, status = 200) => route.fulfill({ status, json: body });
    if (path === "/api/health") return json({ status: "ok", llm: {}, login: o.me !== undefined });
    if (path === "/api/auth/me") return json(o.me ?? null);
    if (o.old || !path.startsWith(CONFIG.api)) return json({ detail: "Not Found" }, 404);
    const name = path.slice(CONFIG.api.length + 1);
    if (name === "info") return json({ version: "test" });
    if (name === "studio") return route.fulfill({ body: STUDIO, contentType: "text/html" });
    if (name === "samples/s") return json({ session: SESSION, found: { cookies: { count: 2, examples: ["sid…"] } } });
    sent[name] = route.request().postDataJSON() as Work;
    if (name === "scan") return json({ found: {} });
    if (name === "smoke") return json({ commands: "curl one\n" });
    return route.fulfill({ body: "zip", contentType: "application/zip", headers: { "Content-Disposition": 'attachment; filename="shop-replay.zip"' } });
  });
  return sent;
}

test("load a sample, make a call end in a reset, and download the bundle", async ({ page }) => {
  const errors = watchErrors(page), sent = await backend(page);
  await page.goto("/realityreplay");
  const studio = page.frameLocator('iframe[title="RealityReplay"]');
  await studio.getByRole("button", { name: /Shop sample/ }).click();
  await expect(studio.getByText("Loaded 2 calls.")).toBeVisible();
  await expect(studio.getByText("2 found")).toBeVisible();
  await studio.getByRole("button", { name: /GET \/api\/cart/ }).nth(1).click();
  await studio.getByLabel("Ending").selectOption("tcp_rst_mid_body");
  await expect(studio.getByLabel(/Body bytes before it/)).toHaveValue("4");
  await studio.getByText("Recorded response headers and body").click();
  await expect(studio.getByText("<img src=x onerror=alert(1)>")).toBeVisible();
  const r = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
  expect(r.violations.filter((v) => ["serious", "critical"].includes(v.impact ?? "")).map((v) => `${v.id}: ${v.nodes.slice(0, 4).map((n) => n.target).join(" ; ")}`)).toEqual([]);
  const download = page.waitForEvent("download");
  await studio.getByRole("button", { name: "Download replay bundle (.zip)" }).click();
  expect((await download).suggestedFilename()).toBe("shop-replay.zip");
  expect(sent.export.port).toBe(9000);
  expect(sent.export.session.exchanges[1].fault).toMatchObject({ kind: "tcp_rst_mid_body", after_bytes: 4 });
  expect(errors).toEqual([]);
});

test("filter, delete and undo", async ({ page }) => {
  await backend(page);
  await page.goto("/realityreplay");
  const studio = page.frameLocator('iframe[title="RealityReplay"]');
  await studio.getByRole("button", { name: /Shop sample/ }).click();
  await expect(studio.getByText("Loaded 2 calls.")).toBeVisible();
  await studio.getByLabel("Filter calls").fill("502");
  await expect(studio.getByText("(1 of 2)")).toBeVisible();
  await studio.getByRole("button", { name: "Delete shown" }).click();
  await expect(studio.getByText("(1)")).toBeVisible();
  await studio.getByRole("button", { name: "Undo delete" }).click();
  await expect(studio.getByText("(2)")).toBeVisible();
});

test("says what to do when the backend is old, away, or the visitor is a learner", async ({ page }) => {
  await backend(page, { old: true });
  await page.goto("/realityreplay");
  await expect(page.getByRole("heading", { name: "Restart the backend for RealityReplay" })).toBeVisible();
  await page.unrouteAll();
  await page.route(/:8005\/api\//, (route) => route.abort());
  await page.reload();
  await expect(page.getByRole("heading", { name: "RealityReplay needs the backend" })).toBeVisible();
  await page.unrouteAll();
  await backend(page, { me: { name: "Lee", role: "learner", may_deploy: false, must_change: false } });
  await page.reload();
  await expect(page.getByRole("heading", { name: "RealityReplay is for teachers here" })).toBeVisible();
});
