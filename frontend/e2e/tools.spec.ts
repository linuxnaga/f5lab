import { expect, test, type FrameLocator } from "@playwright/test";
import { LTM, frame } from "./helpers";

// Drops a text file on a tool page, as a person dragging it from the desktop would.
async function dropFile(f: FrameLocator, name: string, text: string) {
  await f.locator("body").evaluate((body, [n, t]) => {
    const dt = new DataTransfer(); dt.items.add(new File([t], n, { type: "text/plain" }));
    for (const type of ["dragenter", "dragover", "drop"]) body.dispatchEvent(new DragEvent(type, { dataTransfer: dt, bubbles: true, cancelable: true }));
  }, [name, text]);
}

test("dropping a file on a tool loads it, and the export menu saves a file", async ({ page }) => {
  await page.goto("/net");
  const f = frame(page, "Network view");
  await dropFile(f, "bigip_base.conf", LTM[0].text);
  await expect(f.locator("#stat")).toContainText("2 VLANs");
  await expect(f.locator("#drop")).toBeHidden();
  await f.locator("#exp summary").click();
  const [dl] = await Promise.all([page.waitForEvent("download"), f.getByRole("button", { name: "Report (Markdown)" }).click()]);
  expect(dl.suggestedFilename()).toBe("bigip_base-network.md");
  await expect(f.locator("#exp")).not.toHaveAttribute("open", "");
});

test("'/' goes to the filter, Escape closes the export menu, the config panel toggles", async ({ page }) => {
  await page.goto("/fix");
  const f = frame(page, "Fix commands");
  await f.locator("#map").click();
  await f.locator("body").press("/");
  await expect(f.locator("#q")).toBeFocused();
  await f.locator("#exp summary").click();
  await f.locator("#map").click({ position: { x: 5, y: 5 } });
  await expect(f.locator("#exp")).not.toHaveAttribute("open", "");
  const open = await f.locator("#cfg").isVisible();
  await f.locator("#tCfg").click();
  await expect(f.locator("#cfg")).toBeVisible({ visible: !open });
});

test("a dropped archive is sent to the Start page, not read as text", async ({ page }) => {
  await page.goto("/upgrade");
  const f = frame(page, "Upgrade readiness");
  await dropFile(f, "box.ucs", "not really a ucs");
  await expect(f.locator("#toast")).toContainText("Start page");
});

test("a file of megabytes: the box shows its start, read-only, and the tool reads all of it", async ({ page }) => {
  const fs = await import("node:fs"), src = fs.readFileSync(`${__dirname}/../tools/bench.mjs`, "utf8");
  const gen = src.slice(src.indexOf("function big"), src.indexOf("export { big }"));
  await page.goto("/net");
  const f = frame(page, "Network view");
  await expect(f.locator("#stat")).not.toBeEmpty();
  await page.evaluate(([g]) => {
    const big = new Function(`${g}; return big;`)() as (n: number) => string;
    const fr = document.querySelector<HTMLIFrameElement>('iframe[title="Network view"]')!, d = fr.contentDocument!, w = fr.contentWindow as Window & typeof globalThis;
    const dt = new w.DataTransfer(); dt.items.add(new w.File([big(2000)], "big.conf", { type: "text/plain" }));
    for (const type of ["dragenter", "dragover", "drop"]) d.body.dispatchEvent(new w.DragEvent(type, { dataTransfer: dt, bubbles: true, cancelable: true }));
  }, [gen] as const);
  await expect(f.locator("#stat")).toContainText("40 VLANs, 80 self IPs");
  await expect(f.locator("#src")).toHaveJSProperty("readOnly", true);
  const [all, shown] = await f.locator("#src").evaluate((el: HTMLTextAreaElement) => [el.value.length, Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value")!.get!.call(el).length]);
  expect(all).toBeGreaterThan(1_500_000); expect(shown).toBeLessThan(201_000);
  await f.locator("#clear").click();
  await expect(f.locator("#src")).toHaveJSProperty("readOnly", false);
});

// The older tools use the shared page code too (drops, toasts, saving).
for (const [href, title] of [["/ltm", "LTM viewer"], ["/ssl", "SSL report"], ["/irule", "iRule analyzer"], ["/as3", "AS3 converter"], ["/diff", "Config diff"]] as const) {
  test(`${title}: a dropped config loads, an archive gets a pointer to the Start page`, async ({ page }) => {
    await page.goto(href);
    const f = frame(page, title), before = await f.locator("#stat").textContent();
    await dropFile(f, "bigip.conf", LTM[1].text);
    await expect(f.locator("#stat")).not.toHaveText(before ?? "");
    await expect(f.locator("#drop")).toBeHidden();
    await dropFile(f, "box.ucs", "x");
    await expect(f.locator("#toast")).toContainText(/Start page|archive/);
  });
}

test("SSL report: the CSV export saves through the shared code", async ({ page }) => {
  await page.goto("/ssl");
  const f = frame(page, "SSL report");
  await f.locator("#exp summary").click();
  const [dl] = await Promise.all([page.waitForEvent("download"), f.getByRole("button", { name: /CSV/ }).click()]);
  expect(dl.suggestedFilename()).toMatch(/\.csv$/);
});

test("findings explain why they matter", async ({ page }) => {
  await page.goto("/health");
  const f = frame(page, "Health report");
  const why = f.locator("li").filter({ hasText: /is not longer than interval/ }).first().locator("details.why");
  await expect(why).toBeVisible();
  await why.locator("summary").click();
  await expect(why).toContainText("3 × interval + 1");
});

test("health report exports tickets for Jira and ServiceNow", async ({ page }) => {
  await page.goto("/health");
  const f = frame(page, "Health report");
  await expect(f.locator("#stat")).not.toBeEmpty();
  for (const [label, file] of [["Tickets for Jira (CSV)", /-jira-tickets\.csv$/], ["Tickets for ServiceNow (CSV)", /-servicenow-incidents\.csv$/]] as const) {
    await f.locator("#exp summary").click();
    const [dl] = await Promise.all([page.waitForEvent("download"), f.getByRole("button", { name: label }).click()]);
    expect(dl.suggestedFilename()).toMatch(file);
  }
});

test("SSL report plans certificate renewals", async ({ page }) => {
  await page.goto("/ssl");
  const f = frame(page, "SSL report");
  await f.getByRole("tab", { name: /Renewals/ }).click();
  await f.locator("#renDays").selectOption("365");
  await expect(f.locator("#ren pre").first()).toContainText("gen-csr common-name");
  const [dl] = await Promise.all([page.waitForEvent("download"), f.locator('[data-save="swapScript"]').click()]);
  expect(dl.suggestedFilename()).toBe("renewal-2-swap.sh");
});
