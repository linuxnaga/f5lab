import { expect, test } from "@playwright/test";
import { frame, watchErrors } from "./helpers";

// Every tab opens without an error, in the shell and inside its frame.
const TABS = [
  ["/health", "Health report"], ["/fleet", "Fleet view"], ["/search", "Fleet search"], ["/harden", "Hardening check"], ["/pcap", "Packet capture"], ["/replay", "ChronoPacket"], ["/blast", "BlastBoard"], ["/ruletwin", "RuleTwin"], ["/cipherlab", "CipherLab"], ["/waf-tuner", "WAF Tuner"], ["/cve", "CVE Matcher"], ["/capacity", "CapacityLens"], ["/failurelab", "FailureLab"], ["/gateway-api", "Gateway API Converter"], ["/dojo", "PacketDojo"], ["/cutover", "CutoverPilot"], ["/postmortem", "PostmortemForge"], ["/lesson", "TraceLesson"], ["/policy", "iRule to policy"], ["/to-nginx", "LTM to NGINX"], ["/review", "Change review"], ["/ask", "Ask about a config"], ["/ltm", "LTM viewer"], ["/gtm", "GTM viewer"], ["/apm", "APM visualizer"], ["/net", "Network view"], ["/afm", "Firewall (AFM)"], ["/as3view", "AS3 declaration"],
  ["/waf", "WAF policy"], ["/ssl", "SSL report"], ["/irule", "iRule analyzer"], ["/nginx", "NginxLens"], ["/path", "Path tracer"], ["/dns", "DNS end to end"], ["/ha", "HA pair check"],
  ["/logs", "Log timeline"], ["/diff", "Config diff"], ["/drift", "Drift over time"], ["/upgrade", "Upgrade readiness"], ["/fix", "Fix commands"], ["/as3", "AS3 converter"],
  ["/report", "Handover report"], ["/sanitize", "Sanitizer"],
] as const;

for (const [href, title] of TABS) {
  test(`${title} opens with its sample and no errors`, async ({ page }) => {
    const errors = watchErrors(page);
    // The AI tab looks for the backend when it opens, and browsers log a request that fails.
    if (href === "/ask") await page.route(/:8005\/api\/health/, (r) => r.fulfill({ json: { status: "ok", llm: {}, ask_config: false } }));
    await page.goto(href);
    const f = frame(page, title);
    await expect(f.locator("body")).not.toBeEmpty();
    await expect(f.locator("button").first()).toBeVisible();
    await page.waitForTimeout(500);
    expect(errors).toEqual([]);
  });
}

test("menus show the tool you are in, and lead to the others", async ({ page }) => {
  await page.goto("/path");
  const nav = page.getByRole("navigation", { name: "Tools" });
  await expect(nav.getByRole("button", { name: /Path tracer/ })).toBeVisible();
  await nav.getByRole("button", { name: "Understand" }).click();
  await page.getByRole("menuitem", { name: /SSL report/ }).click();
  await expect(page).toHaveURL(/\/ssl$/);
  await expect(nav.getByRole("button", { name: /SSL report/ })).toBeVisible();
});

test("Cmd/Ctrl-K finds a tool by what it does, from the shell and from inside a tool", async ({ page }) => {
  await page.goto("/ltm");
  await frame(page, "LTM viewer").locator("body").click();
  await frame(page, "LTM viewer").locator("body").press("ControlOrMeta+k");
  const box = page.getByRole("dialog", { name: "Find a tool" });
  await expect(box).toBeVisible();
  await box.getByRole("combobox").or(box.getByLabel("Find a tool")).first().fill("failover");
  await expect(box.getByRole("option").first()).toContainText("HA pair check");
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/\/ha$/);
});

test("phone: the bar scrolls, the switcher works @phone", async ({ page }) => {
  await page.goto("/health");
  await page.getByRole("button", { name: "Find a tool" }).click();
  await page.getByLabel("Find a tool").last().fill("ssl");
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/\/ssl$/);
});
