import { readFileSync } from "node:fs";
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import { frame, watchErrors } from "./helpers";

const EVIL = "<img src=x onerror=alert(1)>";

async function sound(page: Page, what: string) {
  for (const width of [1440, 390]) {
    await page.setViewportSize({ width, height: 844 });
    const r = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
    expect.soft(r.violations.filter((v) => ["serious", "critical"].includes(v.impact ?? "")).map((v) => `${v.id}: ${v.nodes.slice(0, 4).map((n) => n.target).join(" ; ")}`), `${what} at ${width}`).toEqual([]);
    expect.soft(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth), `${what} is not wider than ${width}`).toBeLessThanOrEqual(0);
  }
}
for (const [url, views] of [["cipherlab", ["who", "list", "all"]], ["waf-tuner", ["groups", "excs"]], ["cve-matcher", ["boxes", "cves"]]] as const)
  for (const v of views)
    test(`accessible when filled: ${url} ${v}`, async ({ page }) => {
      await page.goto(`/tools/${url}.html`);
      await page.locator(`#views [data-v=${v}]`).click();
      await page.evaluate(() => { for (const d of document.querySelectorAll<HTMLDetailsElement>("#stage details")) d.open = true; });
      await sound(page, `${url} ${v}`);
    });

test("CipherLab: dropping TLS 1.2 breaks clients, and the commands can be saved", async ({ page }) => {
  const errors = watchErrors(page);
  await page.goto("/cipherlab");
  const f = frame(page, "CipherLab");
  await f.getByLabel("Drop TLS 1.2").check();
  await expect(f.locator("#who")).toContainText("Java 8");
  await f.locator("#exp summary").click();
  const [d] = await Promise.all([page.waitForEvent("download"), f.getByRole("button", { name: "tmsh commands" }).click()]);
  const text = readFileSync(await d.path(), "utf8");
  expect(text).toContain("tmsh modify ltm profile client-ssl");
  expect(text).toContain("# To go back");
  expect(errors).toEqual([]);
});

test("WAF Tuner: overrule a group, and be warned about the attack it lets through", async ({ page }) => {
  const errors = watchErrors(page);
  await page.goto("/waf-tuner");
  const f = frame(page, "WAF Tuner");
  const g = f.locator("#groups li", { hasText: "UNION SELECT" }).first();
  await g.getByRole("button", { name: "It is a false positive" }).click();
  await f.getByRole("tab", { name: "Exceptions (5)" }).click();
  await expect(f.locator("#excs .box").first()).toContainText("1 request that looks like an attack would pass too");
  await f.locator("#exp summary").click();
  const [d] = await Promise.all([page.waitForEvent("download"), f.getByRole("button", { name: "Policy modifications (JSON)" }).click()]);
  expect(d.suggestedFilename()).toBe("shop_policy-modifications.json");
  expect(JSON.parse(readFileSync(await d.path(), "utf8")).modifications).toHaveLength(5);
  await f.getByRole("tab", { name: /Groups/ }).click();
  await f.locator("#src").fill(`ASM:unit_hostname="h",policy_name="${EVIL}",violations="Illegal URL",ip_client="${EVIL}",uri="/${EVIL}",method="GET",username="${EVIL}",support_id="${EVIL}"`);
  await expect(f.locator("#groups h3")).toHaveText(["Illegal URL"]);
  expect(await f.locator("#stage img").count()).toBe(0);
  expect(errors).toEqual([]);
});

test("CVE Matcher: open an advisory file, keep it, and forget it", async ({ page }) => {
  const errors = watchErrors(page);
  await page.goto("/cve");
  const f = frame(page, "CVE Matcher");
  await expect(f.locator("#advs")).toContainText("Sample only");
  await f.getByRole("button", { name: /^lab1/ }).click();
  await expect(f.locator("#boxes")).toContainText("lab1.example.com runs 15.1.10");
  const cve = { id: "CVE-2099-0001", published: "2099-01-01T00:00:00", lastModified: "2099-01-01T00:00:00", descriptions: [{ lang: "en", value: `Made up ${EVIL}` }], metrics: {}, configurations: [{ nodes: [{ cpeMatch: [{ vulnerable: true, criteria: "cpe:2.3:a:f5:big-ip_local_traffic_manager:*:*:*:*:*:*:*:*", versionStartIncluding: "15.1.0", versionEndExcluding: "15.1.11" }] }] }] };
  await f.locator("#adv").setInputFiles({ name: "f5.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify({ totalResults: 1, timestamp: "2020-01-01T00:00:00.000", vulnerabilities: [{ cve }] })) });
  await expect(f.locator("#advs")).toContainText("Download it again");
  await expect(f.locator("#boxes .cv li")).toHaveCount(1);
  await expect(f.locator("#boxes")).toContainText(EVIL);
  expect(await f.locator("#stage img").count()).toBe(0);
  await page.reload();
  await expect(f.locator("#advs"), "kept over a reload").toContainText("1 advisories, downloaded 2020-01-01");
  await f.locator("#clear").click();
  await f.locator("#src").fill("a1 15.1.10 ltm\na2 15.1.11 ltm");
  await f.getByRole("tab", { name: "CVEs" }).click();
  await expect(f.locator("#cves tbody tr")).toHaveText(/CVE-2099-0001.*affected.*-/);
  await f.getByRole("button", { name: "Forget this data" }).click();
  await expect(f.locator("#advs")).toContainText("Sample only");
  expect(errors).toEqual([]);
});
