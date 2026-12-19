import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import { LTM, frame, watchErrors } from "./helpers";

const LLM = { openai: false, gemini: false, claude: true, ollama: false };
async function accessible(page: Page) {
  const r = await new AxeBuilder({ page }).analyze();
  expect(r.violations.filter((v) => ["serious", "critical"].includes(v.impact ?? "")).map((v) => `${v.id}: ${v.nodes.map((n) => n.target).join(" ; ")}`)).toEqual([]);
}
/** A small backend: answers per "METHOD /path", and keeps what it was sent. */
async function answer(page: Page, routes: Record<string, (body: Record<string, unknown>) => { status?: number; json: unknown }>) {
  const sent: { key: string; body: Record<string, unknown> }[] = [];
  await page.route(/:8005\/api\//, (route) => {
    const req = route.request(), key = `${req.method()} ${new URL(req.url()).pathname}`;
    const cors = { "access-control-allow-origin": new URL(page.url()).origin, "access-control-allow-credentials": "true", "access-control-allow-methods": "*", "access-control-allow-headers": "content-type,x-learner" };
    if (req.method() === "OPTIONS") return route.fulfill({ status: 204, headers: cors });
    const body = (req.postDataJSON() ?? {}) as Record<string, unknown>, f = routes[key];
    sent.push({ key, body });
    const r = f ? f(body) : { status: 404, json: { detail: `${key} has no answer here` } };
    return route.fulfill({ status: r.status ?? 200, json: r.json, headers: cors });
  });
  return sent;
}

test("ask about a config: only the cleaned part goes out, and the answer has the real names @phone", async ({ page }) => {
  const errors = watchErrors(page);
  const sent = await answer(page, {
    "GET /api/health": () => ({ json: { status: "ok", llm: LLM, llm_default: "claude", ask_config: true, login: false } }),
    "POST /api/ask-config": (b) => {
      const pool = /^ltm pool (\S+)/m.exec(String(b.config))![1];
      return { json: { answer: `Look at ${pool} first.`, evidence: [`pool ${pool}`], commands: [`tmsh show ltm pool ${pool} members`], unsure: "Live state is not in the config." } };
    },
  });
  await page.goto("/ask");
  const f = frame(page, "Ask about a config");
  await expect(f.getByText(/answered by Claude/)).toBeVisible();
  await f.getByLabel("Virtual server").selectOption({ label: "vs_app_https" });
  await f.getByLabel("Question", { exact: true }).fill("Why is vs_app_https slow?");
  expect(sent.filter((s) => s.key !== "GET /api/health")).toEqual([]);
  await f.getByRole("button", { name: "Show what will be sent" }).click();
  const shown = await f.getByLabel("What will be sent").innerText();
  expect(shown).not.toContain("vs_app_https");
  expect(sent.filter((s) => s.key !== "GET /api/health"), "looking sends nothing").toEqual([]);
  await accessible(page);
  await f.getByRole("button", { name: "Send this" }).click();
  await expect(f.getByText(/Look at .*pool/)).toBeVisible();
  const body = sent.find((s) => s.key === "POST /api/ask-config")!.body;
  expect(shown.replace(/\s+/g, "")).toContain(String(body.config).replace(/\s+/g, ""));
  const answered = await f.locator("#talk .an").innerText(), real = LTM[1].text.match(/^ltm pool (\S+)/gm)!.map((x) => x.split("/").pop());
  expect(real.some((n) => answered.includes(n!)), answered).toBe(true);
  await expect(f.getByText("Why is vs_app_https slow?")).toBeVisible();
  await accessible(page);
  expect(errors).toEqual([]);
});

test("ask about a config is off until the backend allows it", async ({ page }) => {
  await answer(page, { "GET /api/health": () => ({ json: { status: "ok", llm: LLM, llm_default: "claude", ask_config: false } }) });
  await page.goto("/ask");
  const f = frame(page, "Ask about a config");
  await expect(f.getByText("Questions are switched off.")).toBeVisible();
  await f.getByLabel("Question", { exact: true }).fill("What is this?");
  await f.getByRole("button", { name: "Show what will be sent" }).click();
  await expect(f.getByRole("button", { name: "Send this" })).toBeDisabled();
});

test("the guided tour opens the demo config in one tool after another @phone", async ({ page }) => {
  const errors = watchErrors(page);
  await page.goto("/");
  await page.getByRole("button", { name: "Take the tour" }).click();
  const tour = page.getByRole("region", { name: "Guided tour" });
  for (const [url, title] of [["/health", "Health report"], ["/ltm", "LTM viewer"], ["/fix", "Fix commands"], ["/review", "Change review"], ["/sanitize", "Sanitizer"]]) {
    await expect(page).toHaveURL(new RegExp(`${url}$`));
    await expect(tour.getByRole("heading")).toBeFocused();
    await expect(frame(page, title).locator("body")).toContainText(/demo config|vs_shop/);
    await tour.getByRole("button", { name: "Next" }).click();
  }
  await expect(page).toHaveURL(/\/$/);
  await accessible(page);
  await tour.getByRole("button", { name: "Done" }).click();
  await expect(tour).toBeHidden();
  expect(errors).toEqual([]);
});

const person = (name: string, role: string, more = {}) => ({ name, role, must_change: false, may_deploy: role === "teacher", created_at: "2026-12-19T08:00:00Z", ...more });
const base = {
  "GET /api/meta": () => ({ json: { modules: ["LTM"], difficulties: ["Beginner"], tmos_versions: ["17.5.1"], presets: {}, template_scenarios: [] } }),
  "GET /api/scenarios": () => ({ json: { llm_available: false, scenarios: [] } }),
  "GET /api/health": () => ({ json: { status: "ok", llm: LLM, llm_default: null, ask_config: false, login: true } }),
};

test("a learner logs in, chooses a password, and is not offered what only teachers may do", async ({ page }) => {
  await answer(page, {
    ...base,
    "GET /api/auth/me": () => ({ json: null }),
    "POST /api/auth/login": (b) => (b.password === "given-once" ? { json: person("Lee", "learner", { must_change: true }) } : { status: 401, json: { detail: "the name or the password is not right" } }),
    "POST /api/auth/password": () => ({ json: person("Lee", "learner") }),
    "POST /api/auth/logout": () => ({ json: { ok: true } }),
  });
  await page.goto("/labs");
  await page.getByLabel("Name").fill("Lee");
  await page.getByLabel("Password").fill("wrong");
  await page.getByRole("button", { name: "Log in" }).click();
  await expect(page.getByText("the name or the password is not right")).toBeVisible();
  await accessible(page);
  await page.getByLabel("Password").fill("given-once");
  await page.getByRole("button", { name: "Log in" }).click();
  await page.getByLabel("The password you were given").fill("given-once");
  await page.getByLabel("New password (10").fill("a long enough one");
  await page.getByLabel("New password again").fill("another one here");
  await page.getByRole("button", { name: "Save" }).click();
  await expect(page.getByText("The two new passwords are not the same.")).toBeVisible();
  await page.getByLabel("New password again").fill("a long enough one");
  await page.getByRole("button", { name: "Save" }).click();
  await expect(page.getByText("Lee (learner)")).toBeVisible();
  await expect(page.getByRole("tab", { name: "My labs" })).toBeVisible();
  await expect(page.getByRole("tab", { name: "Class" })).toHaveCount(0);
  await expect(page.getByText(/Hypervisor/)).toHaveCount(0);
  await page.getByRole("button", { name: "Log out" }).click();
  await expect(page.getByRole("heading", { name: "Log in to LabForge" })).toBeVisible();
});

test("a teacher adds and removes an account, and an ended session asks for the login again", async ({ page }) => {
  let people = [person("Tess", "teacher")], ended = false;
  await answer(page, {
    ...base,
    "GET /api/auth/me": () => ({ json: person("Tess", "teacher") }),
    "GET /api/class": () => (ended ? { status: 401, json: { detail: "log in first" } } : { json: [] }),
    "GET /api/auth/users": () => ({ json: people }),
    "POST /api/auth/users": (b) => { people = [...people, person(String(b.name), String(b.role), { must_change: true })]; return { json: { name: b.name, password: "shown-only-now" } }; },
    "POST /api/auth/users/remove": (b) => { people = people.filter((p) => p.name !== b.name); return { json: { deleted: true } }; },
  });
  await page.goto("/labs");
  await page.getByRole("tab", { name: "Class" }).click();
  await page.getByLabel("New account").fill("Noor");
  await page.getByRole("button", { name: "Add", exact: true }).click();
  await expect(page.getByText("shown-only-now")).toBeVisible();
  await accessible(page);
  await page.getByRole("button", { name: "Remove Noor" }).click();
  await page.getByRole("button", { name: "Really remove Noor" }).click();
  await expect(page.getByRole("button", { name: /Noor/ })).toHaveCount(0);
  ended = true;
  await page.getByRole("tab", { name: "Learn" }).click();
  await page.getByRole("tab", { name: "Class" }).click();
  await expect(page.getByRole("heading", { name: "Log in to LabForge" })).toBeVisible();
});
