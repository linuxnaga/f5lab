import { readFileSync } from "node:fs";
import { join } from "node:path";
import { expect, test } from "@playwright/test";
import { HA, frame, watchErrors } from "./helpers";

// LabForge with its API answered here: meta, health, the scenario catalog (trimmed) and a generated
// lab come from the real backend
// (e2e/fixtures/labforge.json); the deployment is a ready lab with two BIG-IPs and a client.
const FX = JSON.parse(readFileSync(join(__dirname, "fixtures", "labforge.json"), "utf8"));
const LAB = FX.lab.spec.metadata.lab_id as string;

test("a lab with two BIG-IPs opens in the fleet view, one box each, read with one request", async ({ page }) => {
  const errors = watchErrors(page), asked: string[] = [];
  await page.route(/:8005\/api\//, (route) => {
    const path = new URL(route.request().url()).pathname;
    asked.push(`${route.request().method()} ${path}`);
    const json = (body: unknown) => route.fulfill({ json: body });
    if (path === "/api/meta") return json(FX.meta);
    if (path === "/api/health") return json(FX.health);
    if (path === "/api/scenarios") return json(FX.scenarios);
    if (path === "/api/labs/generate") return json(FX.lab);
    if (path === `/api/labs/${LAB}/artifacts`) return json({});
    if (path === `/api/labs/${LAB}/snapshots`) return json({ recording: false, interval_minutes: 5, items: [] });
    if (path === `/api/labs/${LAB}/bigip-configs`) return json({ boxes: [{ node: "bigip1", config: HA[0].a, state: "" }, { node: "bigip2", config: HA[0].b, state: "" }] });
    return route.fulfill({ status: 404, json: { detail: "not in this test" } });
  });
  // The lab's console opens a WebSocket: answered here too, so no backend is needed (or reached).
  const sockets: string[] = [];
  await page.routeWebSocket(/:8005\/ws\//, (ws) => { sockets.push(new URL(ws.url()).pathname); });
  await page.goto("/labs");
  await page.getByRole("tab", { name: "Custom prompt" }).click();
  await page.getByRole("button", { name: "Generate Lab" }).click();
  const fleetButton = page.getByRole("button", { name: "Fleet view (2 BIG-IPs)" });
  await expect(fleetButton).toBeEnabled();
  await fleetButton.click();
  await expect(page).toHaveURL(/\/fleet$/);
  const f = frame(page, "Fleet view");
  await expect(f.locator("#stat")).toContainText("2 BIG-IPs");
  await expect(f.locator("#boxes")).toContainText(`bigip1 (lab ${LAB})`);
  await f.getByRole("tab", { name: /Across the fleet/ }).click();
  await expect(f.getByText(/HA pair bigip1.example.com and bigip2.example.com/).first()).toBeVisible();
  expect(asked.filter((a) => a.includes("bigip-config"))).toEqual([`GET /api/labs/${LAB}/bigip-configs`]);
  expect(sockets).toContain(`/ws/labs/${LAB}/console`);
  expect(errors).toEqual([]);
});
