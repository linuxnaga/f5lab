import { expect, test } from "@playwright/test";
import { DNS, HA, LTM, STATE, dropOnStart, frame, watchErrors } from "./helpers";

test("one config opens straight in its tool", async ({ page }) => {
  await dropOnStart(page, [{ name: "bigip.conf", text: LTM[0].text }]);
  await expect(page).toHaveURL(/\/ltm$/);
  await expect(frame(page, "LTM viewer").locator("#stat")).toContainText("4 virtual servers");
});

test("config and tmsh show output: health report with live state, path tracer skips what was down", async ({ page }) => {
  const errors = watchErrors(page);
  await dropOnStart(page, [{ name: "bigip.conf", text: LTM[0].text }, { name: "show.txt", text: STATE }]);
  await expect(page.getByRole("heading", { name: "Pick where to open them" })).toBeVisible();
  await page.getByRole("button", { name: "Health report for all of these" }).click();
  await expect(page).toHaveURL(/\/health$/);
  const h = frame(page, "Health report");
  await expect(h.getByText("Virtual server vs_www_http is disabled").first()).toBeVisible();
  await page.goto("/");
  await dropOnStart(page, [{ name: "bigip.conf", text: LTM[0].text }, { name: "show.txt", text: STATE }]);
  await page.getByRole("button", { name: "Path tracer" }).click();
  await expect(page).toHaveURL(/\/path$/);
  await expect(frame(page, "Path tracer").locator("#stat")).toContainText("live state with 1 down");
  expect(errors).toEqual([]);
});

test("two units go to the HA pair check", async ({ page }) => {
  await dropOnStart(page, [{ name: "unit1.conf", text: HA[0].a }, { name: "unit2.conf", text: HA[0].b }]);
  await page.getByRole("button", { name: "Check as an HA pair" }).click();
  await expect(page).toHaveURL(/\/ha$/);
  await expect(frame(page, "HA pair check").getByText("port lockdown on self_ha blocks config sync")).toBeVisible();
});

test("several snapshots go to drift; everything can be sanitized or reported", async ({ page }) => {
  const a = LTM[0].text, b = a.replace("        /Common/web3:http {\n            address 10.1.20.13\n        }\n", "");
  await dropOnStart(page, [{ name: "bigip_2026-01-01.conf", text: a }, { name: "bigip_2026-02-01.conf", text: b }]);
  await page.getByRole("button", { name: "Drift over time" }).click();
  await expect(page).toHaveURL(/\/drift$/);
  await expect(frame(page, "Drift over time").getByText("1 changed, 0 added, 0 removed")).toBeVisible();
  await dropOnStart(page, [{ name: "bigip_2026-01-01.conf", text: a }, { name: "bigip_2026-02-01.conf", text: b }]);
  await page.getByRole("button", { name: "Sanitize all of these" }).click();
  await expect(page).toHaveURL(/\/sanitize$/);
  await expect(frame(page, "Sanitizer").locator("#pick")).toBeVisible();
  await dropOnStart(page, [{ name: "bigip.conf", text: a }, { name: "show.txt", text: STATE }]);
  await page.getByRole("button", { name: "Handover report" }).click();
  await expect(page).toHaveURL(/\/report$/);
  await expect(frame(page, "Handover report").getByText("Live state: failover ACTIVE")).toBeVisible();
});

test("a config loaded in one tab is offered in another, without reloading the page", async ({ page }) => {
  await dropOnStart(page, [{ name: "bigip.conf", text: LTM[1].text }]);
  await expect(page).toHaveURL(/\/ltm$/);
  await expect(page.getByText(/Shared: bigip.conf/)).toBeVisible();
  await page.getByRole("navigation", { name: "Tools" }).getByRole("link", { name: /Health report/ }).click();
  await expect(page).toHaveURL(/\/health$/);
  await expect(frame(page, "Health report").getByText(/Virtual server vs_api uses policy Drafts\/policy_api/).first()).toBeVisible();
});

test("a GTM config with the BIG-IPs behind it goes to DNS end to end", async ({ page }) => {
  const D = DNS;
  await dropOnStart(page, [{ name: "bigip_gtm.conf", text: D.gtm }, ...D.units.flatMap((u) => [{ name: `${u.name}.conf`, text: u.text }, ...(u.state ? [{ name: `${u.name}-show.txt`, text: u.state }] : [])])]);
  await page.getByRole("button", { name: "DNS end to end" }).click();
  await expect(page).toHaveURL(/\/dns$/);
  const f = frame(page, "DNS end to end");
  await expect(f.getByText(/vs_api_443 on GTM server bigip_east would be down/)).toBeVisible();
  await f.getByRole("button", { name: "api.example.com" }).click();
  await expect(f.getByText(/From the GTM config alone the answer would be 203.0.113.20/)).toBeVisible();
});

test("an AS3 declaration opens in the AS3 tab, and its tmsh opens in the LTM viewer", async ({ page }) => {
  const decl = { class: "AS3", declaration: { class: "ADC", schemaVersion: "3.50.0", T: { class: "Tenant", A: { class: "Application", vs: { class: "Service_HTTP", virtualAddresses: ["10.9.9.9"], pool: "p" }, p: { class: "Pool", members: [{ servicePort: 80, serverAddresses: ["10.9.8.1"] }] } } } } };
  await dropOnStart(page, [{ name: "app.json", text: JSON.stringify(decl) }]);
  await expect(page).toHaveURL(/\/as3view$/);
  const f = frame(page, "AS3 declaration");
  await expect(f.locator("#stat")).toContainText("1 service");
  await f.getByRole("tab", { name: "As tmsh" }).click();
  await f.getByRole("button", { name: "Open in LTM viewer" }).click();
  await expect(page).toHaveURL(/\/ltm$/);
  await expect(frame(page, "LTM viewer").locator("#stat")).toContainText("1 virtual server");
});

test("an AS3 declaration and a BIG-IP config dropped together are compared", async ({ page }) => {
  const decl = { class: "ADC", schemaVersion: "3.50.0", T: { class: "Tenant", A: { class: "Application", p: { class: "Pool", members: [{ servicePort: 80, serverAddresses: ["10.9.8.1"] }] } } } };
  const box = "ltm pool /T/A/p {\n    members {\n        /T/10.9.8.1:80 {\n            address 10.9.8.1\n        }\n        /T/10.9.8.2:80 {\n            address 10.9.8.2\n        }\n    }\n}\nltm virtual /T/A/old {\n    destination /T/10.9.9.9:80\n}\n";
  await dropOnStart(page, [{ name: "decl.json", text: JSON.stringify(decl) }, { name: "bigip.conf", text: box }]);
  await page.getByRole("button", { name: "Compare the AS3 declaration with this config" }).click();
  await expect(page).toHaveURL(/\/as3view$/);
  const f = frame(page, "AS3 declaration");
  await expect(f.getByText("1 set back", { exact: false })).toBeVisible();
  await expect(f.getByText("Virtual server /T/A/old")).toBeVisible();
});

test("configs of several BIG-IPs go to the fleet view, and a box opens in the health report", async ({ page }) => {
  await dropOnStart(page, [{ name: "lb1.conf", text: HA[0].a }, { name: "lb2.conf", text: HA[0].b }, { name: "web.conf", text: LTM[0].text }]);
  await page.getByRole("button", { name: "Fleet view" }).click();
  await expect(page).toHaveURL(/\/fleet$/);
  const f = frame(page, "Fleet view");
  await expect(f.locator("#stat")).toContainText("3 BIG-IPs");
  await f.getByRole("tab", { name: /Across the fleet/ }).click();
  await expect(f.getByText(/HA pair bigip1.example.com and bigip2.example.com/).first()).toBeVisible();
  await f.getByRole("tab", { name: "Boxes" }).click();
  // Each Open shows that box, even when the health report already shows another one.
  const h = frame(page, "Health report"), nav = page.getByRole("navigation", { name: "Tools" });
  for (const [box, host] of [["lb1", "bigip1.example.com"], ["web", "web"], ["lb2", "bigip2.example.com"]]) {
    await nav.getByRole("button", { name: /Understand|Fleet view/ }).first().click();
    await page.getByRole("menuitem", { name: /Fleet view/ }).click();
    await f.locator(`[data-open="${box}"]`).click();
    await expect(page).toHaveURL(/\/health$/);
    await expect(page.getByText(`Shared: ${host}`, { exact: false })).toBeVisible();
    // The report's heading line names the box it was made from.
    await expect(h.locator("h2.big + p")).toContainText(host === "web" ? "web" : `host ${host}`);
  }
});
