import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import { frame, watchErrors } from "./helpers";

// LabForge's learning features, with answers recorded from the real backend, so no backend is needed.
// To record again: start one on a spare port with an empty LABFORGE_DATA_DIR, then
// (the AI tests need a provider on that backend; a small stand-in that answers like Ollama is enough)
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
    for (const take of tape.calls["GET /api/scenarios"] ?? []) {
      const list = take.json as { scenarios: { key: string; saved?: boolean }[] };
      list.scenarios = list.scenarios.filter((x) => x.saved || ["pool-port", "ha-both-active", "apm-group-typo", "snat-exhaustion"].includes(x.key));
    }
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

  const type = practice.getByRole("textbox", { name: /^Command on/ }), output = practice.getByRole("log");
  await type.fill("tmsh show ltm pool members | grep Reason");
  await type.press("Enter");
  await expect(output).toContainText("marked down by a monitor. Could not connect.");
  await practice.getByRole("button", { name: "client1", exact: true }).click();
  await type.fill("curl http://10.1.10.100/");
  await practice.getByRole("button", { name: "Run" }).click();
  await expect(output).toContainText("Connection reset by peer");
  await type.press("ArrowUp");
  await expect(type).toHaveValue("curl http://10.1.10.100/");
  await accessible(page);

  await practice.getByRole("button", { name: "Open the config in the toolkit" }).click();
  await expect(page).toHaveURL(/\/health$/);
  await expect(frame(page, "Health report").locator("h2.big + p")).toContainText("bigip1.lab.local");
  await expect(frame(page, "Health report").getByText(/shop_pool is offline/).first(), "the simulated live state came along").toBeVisible();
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

test("an access policy lab: logon, APM log, the policy as a flowchart", async ({ page }) => {
  const errors = watchErrors(page), done = await backend(page, "apm");
  await page.goto("/labs");
  await page.getByRole("button", { name: /^APM/ }).click();
  await pick(page, "Sales team locked out of the portal");
  await expect(page.getByRole("button", { name: "Launch Lab" })).toHaveCount(0);
  const practice = page.getByRole("region", { name: "Practice" });
  await practice.getByRole("button", { name: "client1", exact: true }).click();
  const type = practice.getByRole("textbox", { name: /^Command on/ });
  await type.fill("logon alice");
  await type.press("Enter");
  await expect(practice.getByRole("log")).toContainText("access denied");
  await practice.getByRole("button", { name: "bigip1", exact: true }).click();
  await type.fill("grep memberOf /var/log/apm");
  await type.press("Enter");
  await expect(practice.getByRole("log")).toContainText("OU=Groups");
  await practice.getByRole("button", { name: "Open the access policy" }).click();
  await expect(page).toHaveURL(/\/apm$/);
  await expect(frame(page, "APM visualizer").getByText("Sales Only").filter({ visible: true }).first()).toBeVisible();
  done();
  expect(errors).toEqual([]);
});

test("learning path, learner name, class report, and a lab shared and imported", async ({ page, request }) => {
  const errors = watchErrors(page), done = await backend(page, "class");
  await page.goto("/labs");
  await page.getByRole("button", { name: "Who is learning?" }).click();
  await page.getByLabel("Your name").fill("Ada L\u00f6we");
  await page.getByRole("button", { name: "Use", exact: true }).click();
  await expect(page.getByRole("button", { name: "Ada L\u00f6we" })).toBeVisible();
  await page.getByRole("tab", { name: "Learn" }).click();
  await expect(page.getByText("A good place to start")).toBeVisible();
  await accessible(page);
  await page.getByRole("button", { name: "Start this lab" }).click();
  await expect(page.getByRole("heading", { name: "CRM VIP refuses connections on day one" })).toBeVisible();
  await page.getByRole("button", { name: "Practice without deploying" }).click();
  const practice = page.getByRole("region", { name: "Practice" });
  await practice.getByLabel("What is wrong?").selectOption({ label: "crm_vs (Service HTTP)" });
  await practice.getByLabel("Which setting?").selectOption("virtualPort");
  await practice.getByRole("button", { name: "Check my diagnosis" }).click();
  await expect(practice.getByText(/Solved/)).toBeVisible();
  await page.getByRole("tab", { name: "Class" }).click();
  await expect(page.getByRole("row", { name: /Ada L\u00f6we 1 of 1 100/ })).toBeVisible();
  await accessible(page);
  const [file] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: "CSV" }).click()]);
  expect(readFileSync(await file.path(), "utf8")).toContain('"Ada L\u00f6we","1","1"');
  await page.getByRole("tab", { name: "Learn" }).click();
  await expect(page.getByText("Next in First steps")).toBeVisible();

  await page.getByRole("tab", { name: "Lab", exact: true }).click();
  const link = await page.getByRole("link", { name: "Share" }).getAttribute("href");
  const shared = RECORD ? await (await request.get(RECORD + new URL(link!).pathname)).text() : "{}";
  await page.getByRole("tab", { name: "My labs" }).click();
  await page.locator('input[type="file"][accept=".json"]').setInputFiles({ name: "lab.labforge.json", mimeType: "application/json", buffer: Buffer.from(shared) });
  await expect(page.getByRole("heading", { name: "CRM VIP refuses connections on day one" })).toBeVisible();
  await expect(page.getByText(/points$/)).toHaveCount(0);
  done();
  expect(errors).toEqual([]);
});

test("an AI lab: checked, kept, with a tutor, an explanation and a debrief", async ({ page }) => {
  const errors = watchErrors(page), done = await backend(page, "ai");
  await page.goto("/labs");
  await pick(page, "Random connection failures at peak load");
  await expect(page.getByText("Designed by Ollama in 1 try. In the simulation it breaks and recovers as designed.")).toBeVisible();
  await page.getByRole("button", { name: "Keep in my catalog" }).click();
  await expect(page.getByRole("button", { name: "In your catalog" })).toBeDisabled();
  const help = page.getByRole("region", { name: "AI help" });
  await help.getByRole("button", { name: "Ask the tutor" }).click();
  await help.getByLabel("Question for the tutor").fill("why is the member down?");
  await help.getByRole("button", { name: "Ask", exact: true }).click();
  await expect(help.getByRole("log")).toContainText("Which port did it try");
  await accessible(page);
  await help.getByRole("button", { name: "Explain it in my own words" }).click();
  await help.getByLabel(/What is wrong, and how/).fill("The pool uses the wrong port, I think.");
  await help.getByRole("button", { name: "Check my explanation" }).click();
  await expect(help.getByText("Partly right.")).toBeVisible();
  await page.getByRole("button", { name: /Give up/ }).click();
  await help.getByRole("button", { name: "Review how I worked" }).click();
  await expect(help.getByText("You looked at the pool members first.")).toBeVisible();
  await accessible(page);
  await page.reload();
  await page.getByRole("option", { name: /Saved by you/ }).click();
  await page.getByRole("button", { name: "Build Selected Lab" }).click();
  await expect(page.getByText(/From your own catalog/)).toBeVisible();
  done();
  expect(errors).toEqual([]);
});

test("a lab from an incident: names are replaced before anything is sent", async ({ page }) => {
  const errors = watchErrors(page), done = await backend(page, "incident");
  await page.goto("/labs");
  await page.getByRole("tab", { name: "From an incident" }).click();
  await page.getByLabel("Incident", { exact: true }).fill("Users of portal.example-bank.com got resets. The pool member 10.40.12.21 was marked down after the Falcon team changed the monitor send string. INC0045123");
  await page.getByLabel("Also replace these words").fill("Falcon");
  await page.getByRole("button", { name: "Show what will be sent" }).click();
  const sent = page.getByLabel(/This is what will be sent to Ollama/);
  await expect(sent).toHaveValue(/host1\.example\.com got resets\. The pool member ADDRESS-1 .* NAME-1 team .* TICKET-1/);
  await page.getByText("4 things replaced").click();
  await expect(page.getByText("10.40.12.21 \u2192 ADDRESS-1")).toBeVisible();
  await accessible(page);
  await page.getByRole("button", { name: "Build the lab" }).click();
  await expect(page.getByRole("heading", { name: "Health monitor marks a healthy web pool down" })).toBeVisible();
  done();
  expect(errors).toEqual([]);
});

test("class mode: a teacher assigns labs, a learner finds and starts one, and the teacher sees it", async ({ page }) => {
  const errors = watchErrors(page), done = await backend(page, "assign");
  await page.goto("/labs");
  await page.getByRole("tab", { name: "Class" }).click();
  await expect(page.getByText(/Nothing is assigned/)).toBeVisible();
  await page.getByRole("button", { name: "New", exact: true }).click();
  await page.getByLabel("Title").fill("Week 1");
  await page.getByLabel("Note for the learners, if you like").fill("Read the monitor first.");
  await page.getByLabel("Choose from the learning paths").check();
  const choose = page.getByRole("group", { name: "Labs to choose from" });
  await choose.getByLabel(/New shop VIP never comes up/).check();
  await choose.getByLabel(/CRM VIP refuses connections/).check();
  await accessible(page);
  await page.getByRole("button", { name: "Assign", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Week 1" })).toBeVisible();
  await page.getByRole("button", { name: "Who is learning?" }).click();
  await page.getByLabel("Your name").fill("Ann");
  await page.getByRole("button", { name: "Use" }).click();
  await page.getByRole("tab", { name: "Learn" }).click();
  await expect(page.getByText("Read the monitor first.")).toBeVisible();
  await accessible(page);
  await page.getByRole("button", { name: "Start lab 1 of Week 1" }).click();
  await page.getByRole("button", { name: "Practice without deploying" }).click();
  await expect(page.getByRole("region", { name: "Practice" })).toBeVisible();
  await page.getByRole("tab", { name: "Class" }).click();
  const row = page.getByRole("region", { name: "Progress on Week 1" }).getByRole("row", { name: /Ann/ });
  await expect(row).toContainText("Working");
  await accessible(page);
  expect(errors).toEqual([]);
  done();
});
