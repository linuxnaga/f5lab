import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import fs from "node:fs";

// axe-core on the shell and on each tool's frame (axe goes into same-origin frames), with its sample
// loaded. Serious and critical problems fail the test; the report lists them all.
const ROUTES = ["/", "/health", "/fleet", "/search", "/harden", "/pcap", "/replay", "/blast", "/ruletwin", "/cipherlab", "/waf-tuner", "/cve", "/capacity", "/failurelab", "/gateway-api", "/dojo", "/cutover", "/postmortem", "/lesson", "/policy", "/to-nginx", "/review", "/ask", "/ltm", "/gtm", "/apm", "/net", "/afm", "/as3view", "/waf", "/ssl", "/irule", "/nginx", "/path", "/dns", "/ha", "/logs", "/diff", "/drift", "/upgrade", "/fix", "/as3", "/report", "/sanitize"];

for (const r of ROUTES) {
  test(`accessibility: ${r}`, async ({ page }) => {
    await page.goto(r);
    if (r !== "/") await expect(page.frameLocator("iframe").first().locator("body")).not.toBeEmpty();
    await page.waitForTimeout(400);
    const res = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
    const bad = res.violations.filter((v) => v.impact === "serious" || v.impact === "critical");
    if (process.env.A11Y_DUMP) { fs.mkdirSync("test-results/a11y", { recursive: true }); fs.writeFileSync(`test-results/a11y/${r.replace(/\W/g, "_") || "root"}.json`, JSON.stringify(bad.map((v) => ({ id: v.id, impact: v.impact, help: v.help, n: v.nodes.length, nodes: v.nodes.slice(0, 6).map((x) => ({ t: x.target.join(" "), s: x.failureSummary?.slice(0, 200) })) })), null, 1)); }
    const text = bad.map((v) => `${v.impact} ${v.id}: ${v.help} (${v.nodes.length}) e.g. ${v.nodes.slice(0, 3).map((n) => n.target.join(" ")).join(" | ")}`).join("\n");
    expect(text, text).toBe("");
  });
}

test("keyboard only: reach a menu, open a tool, close the switcher with Escape", async ({ page }) => {
  await page.goto("/");
  const nav = page.getByRole("navigation", { name: "Tools" });
  const understand = nav.getByRole("button", { name: "Understand" });
  for (let i = 0; i < 12 && !(await understand.evaluate((el) => el === document.activeElement)); i++) await page.keyboard.press("Tab");
  await expect(understand).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("menu", { name: "Understand" })).toBeVisible();
  await page.keyboard.press("Tab");
  await expect(page.getByRole("menuitem", { name: /Fleet view/ })).toBeFocused();
  await page.keyboard.press("Tab");
  await expect(page.getByRole("menuitem", { name: /Fleet search/ })).toBeFocused();
  await page.keyboard.press("Tab");
  await expect(page.getByRole("menuitem", { name: /LTM viewer/ })).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/\/ltm$/);
  await page.keyboard.press("ControlOrMeta+k");
  await expect(page.getByRole("dialog", { name: "Find a tool" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog", { name: "Find a tool" })).toBeHidden();
});
