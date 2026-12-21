import { readFileSync } from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import { frame, watchErrors } from "./helpers";

// The app on its own, opened from the disk as people will, with the CDN cut off: the built-in styles
// and icons have to be enough.
const FILE = pathToFileURL(path.resolve(__dirname, "../../tracelesson/index.html")).href;
async function open(page: Page) {
  const seen = watchErrors(page), errors = { filter: () => seen.filter((e) => !/Failed to load resource/.test(e)) };   // the CDN is cut off on purpose
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.route(/^https?:/, (r) => r.abort());
  await page.goto(FILE);
  await expect(page.locator(".tl-step").first()).toBeVisible();
  return errors;
}
const step = (p: Page, n: number) => p.locator(`.tl-step[data-n="${n}"]`);
const accessible = async (p: Page) => {
  const r = await new AxeBuilder({ page: p }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
  expect(r.violations.filter((v) => ["serious", "critical"].includes(v.impact ?? "")).map((v) => `${v.id}: ${v.nodes.slice(0, 4).map((n) => n.target).join(" ; ")}`)).toEqual([]);
};

test("from the disk without a network: three lessons, each with its participants and checkpoints", async ({ page }) => {
  const errors = await open(page);
  expect(await page.locator("i[data-lucide]").count(), "every icon is drawn").toBe(0);
  const lesson = page.getByLabel("Choose a lesson");
  await expect(lesson.locator("option")).toHaveCount(3);
  for (const [id, parts, checkpoints] of [["tls-mtls", ["Client", "Server"], 1], ["proxy-502", ["Client", "Proxy / Load Balancer", "Origin Backend"], 2], ["dns-cname-loop", ["Client", "DNS Resolver 1", "DNS Resolver 2", "Authoritative DNS"], 2]] as const) {
    await lesson.selectOption(id);
    await expect(page.locator("#diagHead b")).toHaveText([...parts]);
    await expect(page.locator("#nQuiz")).toHaveText(String(checkpoints));
    await accessible(page);
  }
  await lesson.selectOption("proxy-502");
  await step(page, 11).click();
  await expect(page.locator("#stepFind")).toContainText("HTTP 502 Bad Gateway");
  await page.getByRole("tab", { name: "Hex / ASCII" }).click();
  await expect(page.locator(".tl-hex")).toContainText("02 Bad Gateway..");
  await accessible(page);
  expect(await page.evaluate(() => document.documentElement.scrollHeight - innerHeight), "the page itself does not scroll").toBeLessThanOrEqual(0);
  expect(errors.filter()).toEqual([]);
});

test("classroom: steps ahead are hidden, the checkpoint stops the lesson, and the badge comes at the end", async ({ page }) => {
  const errors = await open(page);
  await page.getByRole("button", { name: "Classroom" }).click();
  await expect(step(page, 2)).toHaveClass(/is-future/);
  await expect(page.locator("#introCard")).toContainText("mutual-auth");
  await page.locator("#diagWrap").focus();
  for (let i = 0; i < 9; i++) await page.keyboard.press("ArrowRight");
  await expect(page.locator("#quizCard")).toContainText("TLS alert: bad certificate");
  await expect(page.getByRole("slider", { name: "Step" })).toHaveValue("8");
  await expect(step(page, 9)).toHaveClass(/is-future/);
  await accessible(page);
  await step(page, 4).click();
  await expect(page.locator("#quizCard")).toContainText("Step 4 is still fine");
  await step(page, 7).click();
  await expect(page.locator("#quizCard")).toContainText("Right: step 7 is where it starts");
  await page.getByRole("button", { name: "Show a hint" }).click();
  await expect(page.locator("#quizCard")).toContainText("Open the step before the alert");
  await page.getByRole("button", { name: /The client sent a certificate the server does not accept/ }).click();
  await expect(page.locator("#quizCard")).toContainText("Root cause");
  await expect(page.locator("#quizCard")).toContainText('trusts "CN=Acme Partner Issuing CA 2');
  await accessible(page);
  await page.getByRole("button", { name: "Continue" }).click();
  await page.keyboard.press("ArrowRight");
  await expect(page.getByRole("dialog", { name: "Lesson complete" })).toBeVisible();
  await expect(page.locator("#badgeText")).toContainText("first try in 0 of 1 checkpoint, and chose the right diagnosis in 1 of 1");
  await expect(page.locator("#cpPills")).toContainText("✓");
  expect(errors.filter()).toEqual([]);
});

test("play runs the trace, a note waits to be read, and the checkpoint pauses it", async ({ page }) => {
  await page.emulateMedia({ reducedMotion: "no-preference" });
  await page.route(/^https?:/, (r) => r.abort());
  await page.goto(FILE);
  await page.getByRole("button", { name: "Classroom" }).click();
  await page.getByRole("button", { name: "2x" }).click();
  await page.getByRole("button", { name: "Start the lesson" }).click();
  await expect(page.locator("#noteCall")).toContainText("only \"Acme Partner Issuing CA 2\"", { timeout: 8000 });
  await expect(page.locator("#quizCard")).toBeVisible({ timeout: 15000 });
  await expect(page.getByRole("button", { name: "Play", exact: true })).toBeVisible();
  await expect(page.locator(".tl-step.is-now")).toHaveAttribute("data-n", "8");
});

test("studio: notes and checkpoints, then a scrubbed lesson file that works with no network", async ({ page, context }) => {
  const errors = await open(page);
  await page.getByLabel("Choose a lesson").selectOption("proxy-502");
  await step(page, 3).click();
  await page.getByLabel(/Instructor note for step 3/).fill("The handshake with shop.acme-corp.com is done.");
  await expect(step(page, 3).locator(".note")).toHaveCount(1);
  await page.getByRole("tab", { name: /Checkpoints/ }).click();
  await page.getByRole("button", { name: "Add a checkpoint at step 3" }).click();
  const d = page.getByRole("dialog", { name: "New checkpoint" });
  await d.getByLabel("Title").fill("Who opens the connection?");
  await d.getByLabel("Step 2: the question").fill("Which side sent the first SYN?");
  await d.getByLabel("Answer A", { exact: true }).fill("The client");
  await d.getByLabel("Answer B", { exact: true }).fill("The proxy");
  await d.getByLabel("The problem starts at step").fill("5");
  await d.getByRole("button", { name: "Save" }).click();
  await expect(d.getByRole("alert")).toContainText("at or before the step");
  await d.getByLabel("The problem starts at step").fill("1");
  await d.getByRole("button", { name: "Save" }).click();
  await expect(page.locator("#qList > li")).toHaveCount(3);
  await page.getByRole("button", { name: "Delete checkpoint 3" }).click();
  await expect(page.locator("#qList > li")).toHaveCount(2);
  await page.keyboard.press("Control+z");
  await expect(page.locator("#qList > li")).toHaveCount(3);
  await page.getByRole("switch", { name: /Privacy scrub/ }).click();
  await expect(page.locator("#diagHead")).toContainText("10.0.1.1 / 10.0.2.1");
  await accessible(page);
  const [file] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: "Export lesson .html" }).click()]);
  const html = readFileSync(await file.path(), "utf8"), data = /id="tl-lesson">([\s\S]*?)<\/script>/.exec(html)![1];
  expect(data.match(/acme|198\.51\.100|203\.0\.113|10\.30\.|eyJhbG|7c1e0a/gi)).toBeNull();
  expect(html).not.toMatch(/<script[^>]+src=/);
  const other = await context.newPage(), asked: string[] = [], errs = watchErrors(other);
  other.on("request", (r) => asked.push(r.url()));
  await other.route("http://lesson.test/**", (r) => r.fulfill({ contentType: "text/html", body: html }));
  await other.goto("http://lesson.test/lesson.html");
  await expect(other.getByText("Shared lesson")).toBeVisible();
  for (const name of ["Studio", "Load trace", "Export lesson .html"]) await expect(other.getByRole("button", { name })).toBeHidden();
  await other.locator("#diagWrap").focus();
  await other.keyboard.press("ArrowRight"); await other.keyboard.press("ArrowRight");
  await expect(other.locator("#noteCall")).toContainText("The handshake with service-");
  await other.keyboard.press("ArrowRight");
  await expect(other.locator("#quizCard")).toContainText("Who opens the connection?");
  expect(asked).toEqual(["http://lesson.test/lesson.html"]);
  expect([...errors.filter(), ...errs]).toEqual([]);
});

test("load a trace: curl output builds a lesson, and junk says what to do", async ({ page }) => {
  await open(page);
  await page.getByRole("button", { name: "Load trace" }).click();
  const d = page.getByRole("dialog", { name: "Load a trace" });
  await d.getByLabel("Or paste it").fill("hello there\nnothing here");
  await d.getByRole("button", { name: "Build lesson" }).click();
  await expect(d.getByRole("alert")).toContainText("No line was understood");
  await d.getByLabel("Or paste it").fill("* Connected to shop.example.com (192.0.2.4) port 80\n> GET /cart HTTP/1.1\n> Host: shop.example.com\n>\n< HTTP/1.1 503 Service Unavailable\n< Server: nginx\n<\n* Connection #0 to host shop.example.com left intact");
  await d.getByRole("button", { name: "Build lesson" }).click();
  await expect(d).toBeHidden();
  await expect(page.locator("#diagHead b")).toHaveText(["Client", "Server"]);
  await expect(page.locator("#nQuiz")).toHaveText("1");
  const [md] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: "Summary .md" }).click()]);
  expect(readFileSync(await md.path(), "utf8")).toMatch(/```mermaid\nsequenceDiagram\n[\s\S]*P1--xP0: HTTP\/1\.1 HTTP\/1\.1 503/);
});

test("in the toolkit: the TraceLesson tab", async ({ page }) => {
  const errors = watchErrors(page);
  await page.goto("/lesson");
  const f = frame(page, "TraceLesson");
  await expect(f.locator("#lessonName")).toHaveText("TLS 1.3 mutual-auth handshake failure");
  await expect(f.locator(".tl-step")).toHaveCount(9);
  expect(errors).toEqual([]);
});

test("phone: the diagram scrolls, the page does not get wider @phone", async ({ page }) => {
  await page.setViewportSize({ width: 412, height: 839 });
  await open(page);
  await page.getByRole("button", { name: "Classroom" }).click();
  expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0);
  await page.getByRole("button", { name: "Next step" }).click();
  await expect(page.getByRole("slider", { name: "Step" })).toHaveValue("2");
  await accessible(page);
});
