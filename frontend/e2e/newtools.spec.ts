import path from "node:path";
import { expect, test } from "@playwright/test";
import { LTM, dropOnStart, frame, watchErrors } from "./helpers";

// eslint-disable-next-line @typescript-eslint/no-require-imports
const capture = require(path.resolve(__dirname, "../tools/pcap-viewer/build.js")).script as () => string;
const shop = Buffer.from((0, eval)(`(() => { ${capture()}\n; return PCAP_SAMPLES[0].make(); })()`) as Uint8Array);

test("hardening check: results, your networks in the commands, accepting a finding, the script", async ({ page }) => {
  const errors = watchErrors(page);
  await page.goto("/harden");
  const f = frame(page, "Hardening check");
  await expect(f.getByText(/controls passed/)).toBeVisible();
  const ssh = f.locator("li", { hasText: "SSH is limited to management networks" });
  await expect(ssh).toContainText("Fail");
  await ssh.getByRole("button", { name: "management networks" }).click();
  await expect(f.getByLabel("Management networks", { exact: true })).toBeFocused();
  await f.getByLabel("Management networks", { exact: true }).fill("10.20.1.0/24, oops");
  await expect(ssh.locator("pre")).toHaveText("tmsh modify sys sshd allow replace-all-with { 10.20.1.0/255.255.255.0 }");
  await expect(f.getByText(/Not used, because it is not an address: oops/)).toBeVisible();
  const root = f.locator("li", { hasText: "Root cannot log in" });
  await root.getByRole("textbox").fill("needed by the backup tool");
  await root.getByRole("textbox").press("Tab");
  await expect(root).toContainText("Accepted");
  await f.getByRole("tab", { name: "Scripts" }).click();
  await expect(f.locator("#tbl pre").first()).toContainText("sys sshd allow");
  await expect(f.locator("#tbl pre").first()).not.toContainText("disablerootlogin");
  expect(errors).toEqual([]);
});

test("fleet search: an address, what stops without it, and nothing found", async ({ page }) => {
  const errors = watchErrors(page);
  await page.goto("/search");
  const f = frame(page, "Fleet search");
  await expect(f.getByText(/objects? on \d of 3 BIG-IPs/)).toBeVisible();
  await f.getByLabel("Search the fleet").fill("10.1.20.21");
  await f.getByRole("tab", { name: "If it goes away" }).click();
  await expect(f.getByText(/2 virtual servers would stop/)).toBeVisible();
  await expect(f.getByText(/pool pool_api has no member left/i).first()).toBeVisible();
  await f.getByLabel("Search the fleet").fill("10.99.99.99");
  await f.getByRole("tab", { name: "Where it is used" }).click();
  await expect(f.getByRole("heading", { name: "Not found" })).toBeVisible();
  expect(errors).toEqual([]);
});

test("a capture dropped on the Start page opens, and leads from a finding to both sides of the connection", async ({ page }) => {
  const errors = watchErrors(page);
  await page.goto("/");
  await page.locator('section[aria-label="Open a file"] input[type="file"]').setInputFiles({ name: "trouble.pcap", mimeType: "application/octet-stream", buffer: shop });
  await expect(page).toHaveURL(/\/pcap$/);
  const f = frame(page, "Packet capture");
  await expect(f.getByText("Capture: trouble.pcap")).toBeVisible();
  await f.locator("li", { hasText: "10.1.20.13:8080 did not answer 2 connections" }).getByRole("button", { name: /Show the 2 connections/ }).click();
  await expect(f.locator("#tbl tr")).toHaveCount(3);
  await f.getByRole("button", { name: /^Open connection/ }).first().click();
  await expect(f.getByText(/These belong together: the BIG-IP trailer names the other side/)).toBeVisible();
  await expect(f.getByText("SYN sent again").first()).toBeVisible();
  await f.getByLabel("Open a capture or a config").setInputFiles({ name: "notes.txt", mimeType: "text/plain", buffer: Buffer.from("hello there, not a capture") });
  await expect(f.getByText("This is not a pcap or pcapng file.")).toBeVisible();
  expect(errors).toEqual([]);
});

test("iRule to policy: convert, refuse with the line, and the swap script", async ({ page }) => {
  const errors = watchErrors(page);
  await page.goto("/policy");
  const f = frame(page, "iRule to policy");
  await expect(f.getByText("2 of 3 iRules can become a policy")).toBeVisible();
  await expect(f.locator("#map li.info")).toContainText("Line 2: It keeps state between requests");
  await f.getByRole("button", { name: "Show the policy" }).first().click();
  await expect(f.locator("#tbl pre").first()).toContainText("tmsh load sys config merge file /var/tmp/route_by_path_policy.conf verify");
  expect(errors).toEqual([]);
});

test("LTM to NGINX: the file, the notes, and on to NginxLens", async ({ page }) => {
  const errors = watchErrors(page);
  await page.goto("/to-nginx");
  const f = frame(page, "LTM to NGINX");
  await expect(f.getByText("3 of 4 virtual servers converted")).toBeVisible();
  await f.getByLabel(/For NGINX Plus/).check();
  await expect(f.locator("pre")).toContainText("health_check");
  await f.getByRole("button", { name: /not converted/ }).click();
  await expect(f.getByText(/vs_outbound is a ip-forward virtual server|vs_outbound/).first()).toBeVisible();
  await f.getByRole("tab", { name: "nginx.conf" }).click();
  await f.getByRole("button", { name: "Open in NginxLens" }).click();
  await expect(page).toHaveURL(/\/nginx$/);
  await expect(frame(page, "NginxLens").getByText(/pool_web/).first()).toBeVisible();
  expect(errors).toEqual([]);
});

test("the Start page offers the new checks for a config, and fleet search for several boxes", async ({ page }) => {
  await dropOnStart(page, [{ name: "a.conf", text: LTM[0].text }, { name: "b.conf", text: LTM[1].text }]);
  await expect(page.getByRole("button", { name: "Hardening check" })).toBeVisible();
  await page.getByRole("button", { name: "Fleet search" }).click();
  await expect(page).toHaveURL(/\/search$/);
  const f = frame(page, "Fleet search");
  await expect(f.locator("#boxes li")).toHaveCount(2);
  await f.getByLabel("Search the fleet").fill("pool_web");
  await expect(f.getByText(/objects? on 1 of 2 BIG-IPs/)).toBeVisible();
});

test("phone: the new tabs fit the screen @phone", async ({ page }) => {
  for (const [href, title] of [["/harden", "Hardening check"], ["/search", "Fleet search"], ["/pcap", "Packet capture"], ["/policy", "iRule to policy"], ["/to-nginx", "LTM to NGINX"]]) {
    await page.goto(href);
    const f = frame(page, title);
    await expect(f.locator("#map")).toBeVisible();
    expect(await f.locator("body").evaluate((b) => b.scrollWidth - b.clientWidth), title).toBeLessThanOrEqual(1);
  }
});
