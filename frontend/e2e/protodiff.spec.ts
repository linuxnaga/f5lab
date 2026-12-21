import { readFileSync } from "node:fs";
import { join } from "node:path";
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page, type Route } from "@playwright/test";
import { watchErrors } from "./helpers";

// The ProtoDiff tab with its backend answered here. The corpus, the run and the summary were recorded from
// the real backend probing the demo targets (protodiff/demo/mock_targets.py): seven probes, every severity.
const FX = JSON.parse(readFileSync(join(__dirname, "fixtures", "protodiff.json"), "utf8"));
const RUN = FX.run;
const summary = (over: Record<string, unknown> = {}) => ({ id: RUN.id, owner: "", created: RUN.created, status: "running", error: "", label_a: RUN.label_a, label_b: RUN.label_b, total: RUN.total, done: 0, counts: { BREAKING: 0, WARN: 0, INFO: 0, MATCH: 0, SKIP: 0 }, risk_score: null, risk_label: null, seconds: 0, ...over });

type Opts = { me?: unknown; startError?: string };
async function backend(page: Page, o: Opts = {}) {
  const posted: unknown[] = [];
  let polls = 0;
  await page.route(/:8005\/api\//, (route: Route) => {
    const url = new URL(route.request().url()), path = url.pathname, json = (body: unknown, status = 200) => route.fulfill({ status, json: body });
    if (path === "/api/health") return json({ status: "ok", llm: {}, login: o.me !== undefined });
    if (path === "/api/auth/me") return json(o.me ?? null);
    if (path === "/api/protodiff/probes") return json(FX.corpus);
    if (path === "/api/protodiff/runs" && route.request().method() === "GET") return json(posted.length ? [summary({ status: "done", done: RUN.total, counts: RUN.counts, risk_score: RUN.report.risk_score, risk_label: RUN.report.risk_label })] : []);
    if (path === "/api/protodiff/runs") {
      posted.push(route.request().postDataJSON());
      return o.startError ? json({ detail: o.startError }, 400) : json(summary());
    }
    if (path === `/api/protodiff/runs/${RUN.id}`) {
      // First answer: three results and still running; then the rest and the final score.
      const since = Number(url.searchParams.get("since") ?? 0);
      polls++;
      if (polls === 1) return json({ ...RUN, ...summary({ done: 3 }), since, results: RUN.results.slice(0, 3), report: undefined });
      return json({ ...RUN, since, results: RUN.results.slice(since) });
    }
    if (path === `/api/protodiff/runs/${RUN.id}/report.md`) return route.fulfill({ body: FX.markdown, contentType: "text/markdown" });
    if (path === `/api/protodiff/runs/${RUN.id}/report.html`) return route.fulfill({ body: "<!DOCTYPE html><title>report</title>", contentType: "text/html", headers: { "Content-Disposition": 'attachment; filename="protodiff-v1.0-baseline-vs-v2.0-upgraded.html"', "Access-Control-Expose-Headers": "Content-Disposition" } });
    return json({ detail: "not in this test" }, 404);
  });
  return posted;
}
const accessible = async (p: Page) => {
  const r = await new AxeBuilder({ page: p }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
  expect(r.violations.filter((v) => ["serious", "critical"].includes(v.impact ?? "")).map((v) => `${v.id}: ${v.nodes.slice(0, 4).map((n) => n.target).join(" ; ")}`)).toEqual([]);
};

test("fill in two targets, run, watch the matrix fill, open a row and take the report", async ({ page, context }) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  const errors = watchErrors(page), posted = await backend(page);
  await page.goto("/protodiff");
  await expect(page.getByRole("heading", { name: "Compare two versions before you upgrade" })).toBeVisible();
  const a = page.getByRole("group", { name: /Target A/ }), b = page.getByRole("group", { name: /Target B/ });
  await a.getByLabel("Name for the report").fill("v1.0 baseline");
  await a.getByLabel("Address", { exact: true }).fill("127.0.0.1:9001");
  await a.getByLabel("TLS address (optional)").fill("127.0.0.1:9443");
  await b.getByLabel("Name for the report").fill("v2.0 upgraded");
  await b.getByLabel("Address", { exact: true }).fill("127.0.0.1:9002");
  await page.getByLabel("TLS server name (SNI)").fill("app.protodiff.test");
  await page.getByRole("checkbox", { name: /Methods/ }).uncheck();
  await expect(page.getByRole("button", { name: /^Run \d+ probes$/ })).toHaveText(`Run ${FX.corpus.probes.length - FX.corpus.probes.filter((p: { category: string }) => p.category === "methods").length} probes`);
  await accessible(page);
  await page.getByRole("button", { name: /^Run \d+ probes$/ }).click();
  expect(posted[0]).toMatchObject({ a: { label: "v1.0 baseline", address: "127.0.0.1:9001", tls_address: "127.0.0.1:9443" }, b: { address: "127.0.0.1:9002", tls_address: "" }, sni: "app.protodiff.test", categories: ["http_framing", "routing", "tls"], probes: [], concurrency: 4, rps: 10 });
  await expect(page.getByRole("button", { name: "Report (.html)" })).toBeVisible();
  await expect(page.getByText(`${RUN.report.risk_score}/100`, { exact: true })).toBeVisible();
  await expect(page.locator("tbody > tr").filter({ has: page.getByRole("button", { expanded: false }) })).toHaveCount(RUN.total);
  // Breaking first, and the filters work.
  await expect(page.locator("tbody > tr").first()).toContainText("BREAKING");
  await page.getByRole("button", { name: /^Info/ }).click();
  await page.getByRole("button", { name: /^Match/ }).click();
  await expect(page.getByText(`${RUN.counts.BREAKING + RUN.counts.WARN} of ${RUN.total} shown`)).toBeVisible();
  await page.getByPlaceholder("probe, RFC or difference").fill("alpn");
  await expect(page.getByText(`1 of ${RUN.total} shown`)).toBeVisible();
  await page.getByRole("button", { name: "alpn-h2-http11" }).click();
  await expect(page.getByText("HTTP/2 is no longer negotiated: clients fall back to HTTP/1.1").first()).toBeVisible();
  await expect(page.locator("pre span").filter({ hasText: /^ALPN: h2$/ })).toHaveClass(/border-l-rose-400/);
  await expect(page.locator("pre span").filter({ hasText: /^ALPN: http\/1\.1$/ })).toHaveClass(/border-l-emerald-400/);
  await accessible(page);
  await page.getByRole("button", { name: "Copy CAB summary" }).click();
  await expect(page.getByText("CAB summary copied as Markdown.")).toBeVisible();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toContain("uri-dup-query");
  const [file] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: "Report (.html)" }).click()]);
  expect(file.suggestedFilename()).toBe("protodiff-v1.0-baseline-vs-v2.0-upgraded.html");
  // The form is remembered.
  await page.reload();
  await expect(page.getByRole("group", { name: /Target A/ }).getByLabel("Address", { exact: true })).toHaveValue("127.0.0.1:9001");
  expect(errors).toEqual([]);
});

test("what the backend refuses is shown, and a learner cannot start runs", async ({ page }) => {
  await backend(page, { startError: "Target B (after): 127.0.0.1:9002 cannot be reached from this server (Connection refused)." });
  await page.goto("/protodiff");
  await page.getByRole("button", { name: /^Run \d+ probes$/ }).click();
  await expect(page.locator("aside").getByRole("alert")).toHaveText("Give an address for both targets.");
  await page.getByRole("group", { name: /Target A/ }).getByLabel("Address", { exact: true }).fill("127.0.0.1:9001");
  await page.getByRole("group", { name: /Target B/ }).getByLabel("Address", { exact: true }).fill("127.0.0.1:9002");
  await page.getByRole("button", { name: /^Run \d+ probes$/ }).click();
  await expect(page.locator("aside").getByRole("alert")).toContainText("cannot be reached from this server");
});

test("a learner sees runs but cannot start one", async ({ page }) => {
  await backend(page, { me: { name: "Lee", role: "learner", must_change: false, may_deploy: false, created_at: "" } });
  await page.goto("/protodiff");
  await expect(page.getByText("Only a teacher can start runs on this server.")).toBeVisible();
  await expect(page.getByRole("button", { name: /^Run \d+ probes$/ })).toBeDisabled();
});

test("without the backend the tab says how to start it", async ({ page }) => {
  await page.route(/:8005\/api\//, (r) => r.abort());
  await page.goto("/protodiff");
  await expect(page.getByRole("heading", { name: "ProtoDiff needs the backend" })).toBeVisible();
  await accessible(page);
});

test("a backend started before ProtoDiff existed is told apart from no backend", async ({ page }) => {
  await page.route(/:8005\/api\//, (r) => new URL(r.request().url()).pathname === "/api/health" ? r.fulfill({ json: { status: "ok", llm: {}, login: false } }) : r.fulfill({ status: 404, json: { detail: "Not Found" } }));
  await page.goto("/protodiff");
  await expect(page.getByRole("heading", { name: "Restart the backend for ProtoDiff" })).toBeVisible();
});

