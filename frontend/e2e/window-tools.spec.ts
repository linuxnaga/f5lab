import { readFileSync } from "node:fs";
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import { frame, watchErrors } from "./helpers";

const TITLE = "<img src=x onerror=alert(1)>";

// The start screens are in a11y.spec.ts; these are the filled ones, wide and narrow.
async function sound(page: Page, what: string) {
  for (const width of [1440, 390]) {
    await page.setViewportSize({ width, height: 844 });
    const r = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
    expect.soft(r.violations.filter((v) => ["serious", "critical"].includes(v.impact ?? "")).map((v) => `${v.id}: ${v.nodes.slice(0, 4).map((n) => n.target).join(" ; ")}`), `${what} at ${width}`).toEqual([]);
    expect.soft(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth), `${what} is not wider than ${width}`).toBeLessThanOrEqual(0);
  }
}
for (const [url, open] of [["ruletwin", ["[data-v=tests]"]], ["cutoverpilot", ["[data-tpl=pool]", "[data-edit]"]], ["cutoverpilot", ["[data-tpl=pool]", "[data-act=go]"]], ["postmortem", ["[data-act=sample]"]], ["postmortem", ["[data-act=sample]", "[data-link]"]], ["postmortem", ["[data-act=sample]", "[data-v=report]"]]] as const)
  test(`accessible when filled: ${url} ${open.join(" ")}`, async ({ page }) => {
    await page.goto(`/tools/${url}.html`);
    for (const s of open) await page.locator(s).first().click();
    await page.waitForTimeout(300);
    await sound(page, url);
  });

test("RuleTwin: run the sample, step, and see the failing test", async ({ page }) => {
  const errors = watchErrors(page);
  await page.goto("/ruletwin");
  const f = frame(page, "RuleTwin");
  await expect(f.locator("body")).toContainText("Multiple redirect/respond invocations not allowed");
  await f.getByRole("tab", { name: /Tests/ }).click();
  await expect(f.locator("body")).toContainText("3 of 4 tests pass");
  expect(errors).toEqual([]);
});

test("CutoverPilot: a window that has to be rolled back, then a postmortem from it", async ({ page }) => {
  const errors = watchErrors(page);
  await page.goto("/cutover");
  const f = frame(page, "CutoverPilot");
  await f.getByRole("button", { name: /^Replace pool members/ }).click();
  await f.getByLabel("Change", { exact: true }).last().fill(TITLE);
  await f.getByRole("button", { name: "Start the window" }).click();
  const out = f.getByLabel("Output"), call = f.locator(".call .w");
  await expect(call).toHaveText("Go");
  for (const text of ["10.1.20.11 available\n10.1.20.12 available", "before-pool.ucs is saved.", "10.1.20.31:8443 available\n10.1.20.32:8443 available"]) { await out.fill(text); await f.getByRole("button", { name: /Mark done|Accept it anyway/ }).click(); }
  await out.fill("10.1.20.31:8443 offline password=hunter2");
  await expect(call).toHaveText("Roll back");
  await expect(f.locator("#chk")).toContainText("not: offline");
  await page.reload();
  await expect(call, "a reload in the middle of the window loses nothing").toHaveText("Roll back");
  expect(await out.inputValue()).toContain("password=[REDACTED]");
  await f.getByRole("button", { name: "It failed" }).click();
  await f.getByRole("button", { name: "Roll back" }).click();
  await f.getByRole("button", { name: "Start the rollback?" }).click();
  while (await f.getByRole("button", { name: "Mark undone" }).count()) await f.getByRole("button", { name: "Mark undone" }).click();
  await f.getByRole("button", { name: "Close the window" }).click();
  await f.getByRole("button", { name: "Close it now?" }).click();
  await expect(call).toHaveText("Rolled back");
  await f.getByRole("button", { name: "Write a postmortem from this" }).click();
  const g = frame(page, "PostmortemForge");
  await expect(page).toHaveURL(/\/postmortem/);
  await expect(g.getByLabel("Title")).toHaveValue(TITLE);
  await expect(g.getByLabel("Root cause")).toHaveValue(/The step "Let traffic onto the first new member"/);
  await g.getByRole("tab", { name: "Report" }).click();
  await expect(g.locator(".rep h1")).toHaveText(TITLE);
  expect(errors).toEqual([]);
});

test("Change review hands its commands and undo script to CutoverPilot", async ({ page }) => {
  await page.goto("/review");
  const r = frame(page, "Change review");
  await r.locator("#exp summary").click();
  await r.getByRole("button", { name: "Plan for CutoverPilot" }).click();
  const f = frame(page, "CutoverPilot");
  await f.getByRole("button", { name: "Make the change", exact: true }).click();
  await expect(f.getByLabel("The way back")).toHaveValue(/# Undo script/);
});

test("PostmortemForge: link evidence, keep a draft, and save the report", async ({ page }) => {
  const errors = watchErrors(page);
  await page.goto("/postmortem");
  const f = frame(page, "PostmortemForge");
  await f.getByRole("button", { name: "Start a postmortem" }).click();
  await f.locator("#add").fill("2026-12-17\n14:02 Ana: the pool is empty\n14:20 Kim: fixed");
  await f.getByRole("button", { name: "Add", exact: true }).first().click();
  await expect(f.locator(".row1.ev.draft")).toHaveCount(2);
  await f.locator("#sec-cause").getByRole("button", { name: "Add" }).click();
  await f.getByLabel("Root cause").fill("The monitor asked for a page that is not there");
  await expect(f.locator("#side")).toContainText("has no evidence");
  await f.locator(".row1", { has: f.getByLabel("Root cause") }).getByRole("button", { name: "Link evidence" }).click();
  await f.locator("#ev-E1").getByRole("button", { name: "Link" }).click();
  await f.locator(".linking").getByRole("button", { name: "Done linking" }).click();
  await expect(f.locator("#side")).not.toContainText("asked for a page that is not there\" has no evidence");
  await f.getByLabel("What this moment was").first().selectOption("began");
  await f.getByLabel("What this moment was").nth(1).selectOption("fixed");
  await expect(f.locator(".tms")).toContainText("18 min");
  await f.locator("#exp summary").click();
  const [d] = await Promise.all([page.waitForEvent("download"), f.getByRole("button", { name: "Postmortem (HTML, to print)" }).click()]);
  const html = readFileSync(await d.path(), "utf8");
  expect(html).toContain("The monitor asked for a page that is not there");
  expect(html).not.toContain("<script");
  expect(errors).toEqual([]);
});
