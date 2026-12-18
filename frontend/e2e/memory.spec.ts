import { expect, test } from "@playwright/test";
import { LTM, dropOnStart, frame } from "./helpers";

// What is stored on this device right now (the name of the remembered config, or null).
const stored = (page: import("@playwright/test").Page) => page.evaluate(() => new Promise<string | null>((resolve) => {
  const r = indexedDB.open("f5-toolkit", 1);
  r.onupgradeneeded = () => r.result.createObjectStore("memory");
  r.onsuccess = () => { const g = r.result.transaction("memory").objectStore("memory").get("shared"); g.onsuccess = () => { resolve(g.result ? g.result.name : null); r.result.close(); }; };
}));

test("remember on this device: off by default, keeps the shared config across a reload, forgets on request", async ({ page }) => {
  await dropOnStart(page, [{ name: "bigip.conf", text: LTM[1].text }]);
  await expect(page.getByText(/Shared: bigip.conf/)).toBeVisible();
  await page.reload();
  await expect(page.getByText(/Shared: bigip.conf/)).toBeHidden();                          // off: nothing kept

  await dropOnStart(page, [{ name: "bigip.conf", text: LTM[1].text }]);
  await page.getByRole("button", { name: /Remember on this device: off/ }).click();
  await page.getByRole("checkbox", { name: /Remember on this device/ }).check();
  await page.keyboard.press("Escape");
  await expect.poll(() => stored(page)).toBe("bigip.conf");
  await page.reload();
  await expect(page.getByText(/Shared: bigip.conf/)).toBeVisible();                         // on: back after a reload
  await expect(frame(page, "LTM viewer").locator("#stat")).toContainText("virtual servers");

  await page.getByRole("button", { name: /Remember on this device: on/ }).click();
  await page.getByRole("button", { name: "Forget it now" }).click();
  await expect(page.getByText(/Shared: bigip.conf/)).toBeHidden();
  await expect.poll(() => stored(page)).toBe(null);
  await page.reload();
  await expect(page.getByText(/Shared: bigip.conf/)).toBeHidden();
  await page.getByRole("button", { name: /Remember on this device: on/ }).click();
  await page.getByRole("checkbox", { name: /Remember on this device/ }).uncheck();          // off again: stays off after a reload
  await page.reload();
  await expect(page.getByRole("button", { name: /Remember on this device: off/ })).toBeVisible();
});
