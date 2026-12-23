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
for (const [url, views] of [["capacity-lens", ["fore", "grow", "coll"]], ["failure-lab", ["what", "weak"]], ["gateway-api", ["yaml", "note"]], ["packet-dojo", ["day", "prac", "prog"]]] as const)
  for (const v of views)
    test(`accessible when filled: ${url} ${v}`, async ({ page }) => {
      await page.goto(`/tools/${url}.html`);
      await page.locator(`#views [data-v=${v}]`).click();
      await page.evaluate(() => { for (const d of document.querySelectorAll<HTMLDetailsElement>("#stage details")) d.open = true; });
      await sound(page, `${url} ${v}`);
    });

test("CapacityLens: a pasted name stays text", async ({ page }) => {
  const errors = watchErrors(page);
  await page.goto("/capacity");
  const f = frame(page, "CapacityLens");
  await expect(f.locator("#fore")).toContainText(/connections/i);
  // Set, not typed: typing 7,000 lines the way fill() does takes minutes on a small machine. A real paste takes a second.
  await f.locator("#src").evaluate((el: HTMLTextAreaElement, evil) => { el.value = el.value.replaceAll("vs_", `vs_${evil}`); el.dispatchEvent(new Event("input", { bubbles: true })); }, EVIL.replaceAll(" ", "/"));
  await f.getByRole("tab", { name: "Growth" }).click();
  await expect(f.locator("#grow")).toContainText("onerror");
  expect(await f.locator("#stage img").count()).toBe(0);
  expect(errors).toEqual([]);
});

test("FailureLab: take out a site, and put it back", async ({ page }) => {
  const errors = watchErrors(page);
  await page.goto("/failurelab");
  const f = frame(page, "FailureLab");
  await f.getByRole("button", { name: "Put all back" }).click();
  await expect(f.locator("#what")).toContainText("Everything is in place");
  await f.locator("#pick label", { hasText: "East" }).first().click();
  await expect(f.locator("#what .apps li.down").first()).toBeVisible();
  await f.getByRole("tab", { name: "Weak points" }).click();
  await f.locator("#weak [data-try]").first().click();
  await expect(f.locator("#what")).toContainText("Out:");
  await f.locator("#clear").click();
  await f.locator("#src").fill(`ltm pool /Common/p { members { /Common/${EVIL.replaceAll(" ", "")}:80 { address 10.0.0.1 } } }\nltm virtual /Common/${EVIL.replaceAll(" ", "")} { destination /Common/192.0.2.1:80 pool /Common/p }`);
  await expect(f.locator("#pick")).toContainText("onerror");
  expect(await f.locator("#stage img").count()).toBe(0);
  expect(errors).toEqual([]);
});

test("Gateway API Converter: settings reach the YAML, and it can be saved", async ({ page }) => {
  const errors = watchErrors(page);
  await page.goto("/gateway-api");
  const f = frame(page, "Gateway API Converter");
  await expect(f.locator("#yaml")).toContainText("3 of 3 virtual servers converted");
  await f.getByLabel("GatewayClass").fill("nginx");
  await f.getByLabel("Namespace").fill("shop");
  await expect(f.locator("#yaml")).toContainText("gatewayClassName: nginx");
  await f.locator("#exp summary").click();
  const [d] = await Promise.all([page.waitForEvent("download"), f.getByRole("button", { name: "gateway.yaml" }).click()]);
  const text = readFileSync(await d.path(), "utf8");
  expect(text).toContain("kind: HTTPRoute");
  expect(text).toContain("namespace: shop");
  expect(text).not.toContain("namespace: default");
  await f.locator("#src").fill(`ltm pool /Common/p { members { /Common/a:80 { address 10.0.0.1 } } }\nltm virtual /Common/v${EVIL.replaceAll(" ", "")} { destination /Common/192.0.2.1:80 ip-protocol tcp pool /Common/p profiles { /Common/http { } } persist { /Common/${EVIL.replaceAll(" ", "")} { } } }`);
  await expect(f.locator("#yaml")).toContainText("1 of 1 virtual server");
  await f.getByRole("tab", { name: "What to check" }).click();
  await expect(f.locator("#note")).toContainText("onerror");
  expect(await f.locator("#stage img").count()).toBe(0);
  expect(errors).toEqual([]);
});

test("PacketDojo: play a trace, keep the score, save the capture", async ({ page }) => {
  const errors = watchErrors(page);
  await page.goto("/dojo");
  const f = frame(page, "PacketDojo");
  await expect(f.locator("#day .cd")).toHaveCount(3);
  await f.locator("[data-daily]").first().click();
  // Check says what is missing instead of doing nothing.
  await f.getByRole("button", { name: "Check" }).click();
  await expect(f.getByRole("alert")).toHaveText("Pick a cause first.");
  await f.locator("input[name=cause]").first().check();
  await expect(f.getByRole("alert")).toHaveCount(0);
  await f.getByRole("button", { name: "Check" }).click();
  await expect(f.getByRole("alert")).toContainText("click the packet in the trace");
  await expect(f.locator("#out")).toHaveCount(0);
  await f.locator("input[name=packet]").nth(3).check();
  await expect(f.locator("input[name=packet]").nth(3), "the keyboard stays where it was").toBeFocused();
  await f.getByRole("button", { name: "Hint" }).click();
  await f.locator("#exp summary").click();
  const [d] = await Promise.all([page.waitForEvent("download"), f.getByRole("button", { name: "This trace (.pcap)" }).click()]);
  expect(readFileSync(await d.path()).subarray(0, 4).toString("hex")).toBe("d4c3b2a1");
  await f.getByRole("button", { name: "Check" }).click();
  await expect(f.locator("#out")).toBeFocused();
  await expect(f.locator("tr.pf").first()).toBeVisible();
  await page.reload();
  await expect(f.locator("[data-daily]"), "played once a day").toHaveCount(2);
  await f.getByRole("tab", { name: "Practice" }).click();
  await f.locator("[data-play=monitor-send]").click();
  await f.getByText("The monitor's request never ends").click();
  await f.locator("tr", { hasText: "HTTP: GET /health" }).first().click();
  await expect(f.locator(".mr")).toContainText("Connection: close\\r\\n");
  await f.getByRole("button", { name: "Check" }).click();
  await expect(f.locator("#out")).toContainText("Right, and that packet proves it");
  expect(errors).toEqual([]);
});

test("PacketDojo: a stored score is not trusted", async ({ page }) => {
  await page.goto("/tools/packet-dojo.html");
  await page.evaluate((e) => localStorage.setItem("packetdojo.log", JSON.stringify({ log: [{ id: e, day: 1, pts: e }, { id: "pool-port", day: 1, ok: true, pts: e }] })), EVIL);
  await page.reload();
  await page.getByRole("tab", { name: "Progress" }).click();
  await expect(page.locator("#prog")).toContainText("of 1 played");
  expect(await page.locator("#stage img").count()).toBe(0);
});
