import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import { frame, watchErrors } from "./helpers";

// LabForge's learning features, with answers recorded from the real backend, so no backend is needed.
// To record again: start one on a spare port with an empty LABFORGE_DATA_DIR, then
//   RECORD=http://127.0.0.1:8125 npx playwright test e2e/learn.spec.ts --workers=1
const RECORD = process.env.RECORD;
type Tape = { at: number; calls: Record<string, { status: number; json: unknown }[]> };

async function backend(page: Page, name: string): Promise<() => void> {
  const file = join(__dirname, "fixtures", `learn-${name}.json`);
  const tape: Tape = RECORD || !existsSync(file) ? { at: Date.now(), calls: {} } : JSON.parse(readFileSync(file, "utf8"));
  const played: Record<string, number> = {};
  if (!RECORD) await page.clock.install({ time: tape.at });  // recorded exams end by the clock
  await page.route(/:8005\/api\//, async (route) => {
    const req = route.request(), url = new URL(req.url()), key = `${req.method()} ${url.pathname}`;
    if (req.method() === "OPTIONS") return route.fulfill({ status: 204, headers: { "access-control-allow-origin": "*", "access-control-allow-methods": "*", "access-control-allow-headers": "*" } });
    if (RECORD) {
      const res = await route.fetch({ url: RECORD + url.pathname });
      const json = await res.json();
      (tape.calls[key] ??= []).push({ status: res.status(), json });
      return route.fulfill({ status: res.status(), json });
    }
    const takes = tape.calls[key];
    if (!takes) return route.fulfill({ status: 404, json: { detail: `${key} is not in the recording` } });
    const i = Math.min(played[key] ?? 0, takes.length - 1);
    played[key] = i + 1;
    return route.fulfill({ status: takes[i].status, json: takes[i].json });
  });
  return () => {
    if (!RECORD) return;
    mkdirSync(join(__dirname, "fixtures"), { recursive: true });
    const scenarios = tape.calls["GET /api/scenarios"]?.[0]?.json as { scenarios: { key: string }[] } | undefined;
    if (scenarios) scenarios.scenarios = scenarios.scenarios.filter((s) => ["pool-port", "ha-both-active"].includes(s.key));
    writeFileSync(file, JSON.stringify(tape));
  };
}
async function pick(page: Page, title: string) {
  await page.getByRole("option", { name: new RegExp(title) }).click();
  await page.getByRole("button", { name: "Build Selected Lab" }).click();
}
async function accessible(page: Page) {
  const r = await new AxeBuilder({ page }).include("main").exclude("iframe").analyze();
  expect(r.violations.filter((v) => ["serious", "critical"].includes(v.impact ?? "")).map((v) => `${v.id}: ${v.nodes.map((n) => n.target).join(" ; ")}`)).toEqual([]);
}

test("practice: read the config in the toolkit, diagnose, score, review, and find it again in My labs", async ({ page }) => {
  const errors = watchErrors(page), done = await backend(page, "practice");
  await page.goto("/labs");
  await pick(page, "New shop VIP never comes up");
  await page.getByRole("button", { name: "Practice without deploying" }).click();
  const practice = page.getByRole("region", { name: "Practice" });
  await expect(practice.getByText(/runs a web server on ports 80 and 443/)).toBeVisible();
  await practice.getByLabel("What is wrong?").selectOption({ label: "shop_vs (Service HTTP)" });
  await practice.getByLabel("Which setting?").selectOption("snat");
  await practice.getByRole("button", { name: "Check my diagnosis" }).click();
  await expect(practice.getByText(/Not this one/)).toBeVisible();

  await practice.getByRole("button", { name: "Open the config in the toolkit" }).click();
  await expect(page).toHaveURL(/\/health$/);
  await expect(frame(page, "Health report").locator("h2.big + p")).toContainText("bigip1.lab.local");
  await page.goBack();

  await practice.getByLabel("What is wrong?").selectOption({ label: "shop_pool (Pool)" });
  await practice.getByLabel("Which setting?").selectOption("members");
  await practice.getByLabel(/Also change it/).check();
  const value = practice.getByLabel(/New value/);
  await value.fill((await value.inputValue()).replace("8080", "80"));
  await accessible(page);
  await practice.getByRole("button", { name: "Check my diagnosis" }).click();
  await expect(practice.getByText(/Solved. Your new value is the same as the official fix/)).toBeVisible();
  await expect(page.getByText("95 points")).toBeVisible();
  await expect(page.getByText("1 wrong attempt: −5")).toBeVisible();

  await page.getByRole("button", { name: "Review this lab" }).click();
  const review = page.getByRole("region", { name: "Lab review" });
  await expect(review.getByText("10.1.20.10:8080")).toBeVisible();
  await accessible(page);
  await review.getByRole("button", { name: "Yours against the official fix" }).click();
  await expect(review.getByText("your version is the official fix")).toBeVisible();
  await review.getByRole("button", { name: "Your change" }).click();
  await review.getByRole("button", { name: "Open in Config diff" }).click();
  await expect(page).toHaveURL(/\/diff$/);
  await expect(frame(page, "Config diff").getByText(/shop_pool/).first()).toBeVisible();

  await page.goto("/labs");
  await expect(page.getByRole("heading", { name: "New shop VIP never comes up after migration" }), "the last lab comes back after a reload").toBeVisible();
  await page.getByRole("tab", { name: "My labs" }).click();
  await expect(page.getByText(/1 of 1 started labs solved, 95 points on average/)).toBeVisible();
  await accessible(page);
  await page.getByRole("button", { name: /^Delete New shop/ }).click();
  await page.getByRole("button", { name: "Delete", exact: true }).click();
  await expect(page.getByText(/No labs yet/)).toBeVisible();
  done();
  expect(errors).toEqual([]);
});

test("a pair lab opens in the HA pair check, which finds the fault", async ({ page }) => {
  const errors = watchErrors(page), done = await backend(page, "pair");
  await page.goto("/labs");
  await pick(page, "Both BIG-IPs claim to be active");
  await expect(page.getByRole("img", { name: "Lab topology diagram" })).toContainText("10.1.30.0/24");
  await page.getByRole("button", { name: "Practice without deploying" }).click();
  await page.getByRole("button", { name: "Open both units in the HA pair check" }).click();
  await expect(page).toHaveURL(/\/ha$/);
  await expect(frame(page, "HA pair check").getByText("port lockdown on ha-self blocks network failover").first()).toBeVisible();
  done();
  expect(errors).toEqual([]);
});

test("exam: the clock runs, help is off, and the report comes at the end", async ({ page }) => {
  const errors = watchErrors(page), done = await backend(page, "exam");
  await page.goto("/labs");
  await page.getByRole("tab", { name: "Exam" }).click();
  await page.getByLabel("Labs").fill("2");
  await accessible(page);
  await page.getByRole("button", { name: "Start the exam" }).click();
  await expect(page.getByRole("timer")).toHaveText(/^(59:\d\d|1:00:00)$/);
  await page.getByRole("button", { name: "Open lab 1" }).click();
  await expect(page.getByText(/0 of 3 answers given for this lab/)).toBeVisible();
  for (const name of [/Reveal Hint/, /Give up/, /Review this lab/]) await expect(page.getByRole("button", { name })).toHaveCount(0);
  await expect(page.getByRole("link", { name: "ZIP" })).toHaveCount(0);
  await page.getByLabel("What is wrong?").selectOption("missing");
  await page.getByLabel("What kind of object?").selectOption("iRule");
  await page.getByRole("button", { name: "Submit answer" }).click();
  await expect(page.getByText("Answer recorded.")).toBeVisible();
  await expect(page.getByText(/1 of 3 answers given/)).toBeVisible();
  await page.getByRole("button", { name: "Back to the exam" }).click();
  await page.getByRole("button", { name: "Finish and see the report" }).click();
  await page.getByRole("button", { name: "End exam" }).click();
  await expect(page.getByText(/Not passed: 0%/)).toBeVisible();
  await expect(page.getByText(/Something is missing iRule \(wrong\)/)).toBeVisible();
  await accessible(page);
  done();
  expect(errors).toEqual([]);
});

test("your own config becomes a lab with a fault in it", async ({ page }) => {
  const errors = watchErrors(page), done = await backend(page, "own");
  await page.goto("/labs");
  await page.getByRole("tab", { name: "Your config" }).click();
  const own = `ltm pool /Common/crm_pool {\n    members {\n        /Common/crm1:8080 {\n            address 192.0.2.10\n        }\n    }\n    monitor /Common/http\n}\nltm virtual /Common/crm_vs {\n    destination /Common/203.0.113.20:80\n    pool /Common/crm_pool\n    profiles {\n        /Common/http { }\n        /Common/tcp { }\n    }\n    rules {\n        /Common/crm_redirect\n    }\n}\nltm virtual /Common/forward_vs {\n    destination /Common/0.0.0.0:0\n}\n`;
  await page.locator('input[type="file"]').first().setInputFiles({ name: "bigip.conf", mimeType: "text/plain", buffer: Buffer.from(own) });
  await expect(page.getByRole("combobox", { name: /^Virtual server/ })).toHaveValue("/Common/crm_vs");
  await expect(page.getByText(/1 more cannot be used, for example \/Common\/forward_vs/)).toBeVisible();
  await page.getByRole("combobox", { name: /^Fault/ }).selectOption({ label: "Virtual server disabled (Beginner)" });
  await accessible(page);
  await page.getByRole("button", { name: "Build this lab" }).click();
  await expect(page.getByRole("heading", { name: "crm_vs went dark for everyone" })).toBeVisible();
  await page.getByText("What differs from your own config").click();
  await expect(page.getByText("iRules are left out: crm_redirect.").last()).toBeVisible();
  done();
  expect(errors).toEqual([]);
});
