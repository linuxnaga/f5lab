import { expect, test } from "@playwright/test";
import fs from "node:fs";
import path from "node:path";

// PERF=1 npm run e2e -- --grep @perf: a generated config with 10,000 virtual servers (8.6 MB)
// dropped on the heaviest pages. Not run by default. The config is generated in the page, from
// tools/bench.mjs, and dropped into the tool's frame, so the test harness does not carry it.
const benchSrc = fs.readFileSync(path.join(__dirname, "../tools/bench.mjs"), "utf8");
const GEN = benchSrc.slice(benchSrc.indexOf("function big"), benchSrc.indexOf("export { big }"));
const N = Number(process.env.PERF_VS || 10000);

const PAGES = [["/ltm", "LTM viewer"], ["/health", "Health report"], ["/net", "Network view"], ["/path", "Path tracer"], ["/report", "Handover report"], ["/fix", "Fix commands"], ["/upgrade", "Upgrade readiness"], ["/sanitize", "Sanitizer"]] as const;
for (const [href, title] of PAGES) {
  test(`@perf ${title} with ${N} virtual servers`, async ({ page }) => {
    test.setTimeout(120_000);
    await page.goto(href);
    await expect(page.frameLocator(`iframe[title="${title}"]`).locator("#stat")).not.toBeEmpty();
    const ms = await page.evaluate(async ([gen, n, t]) => {
      const big = new Function(`${gen}; return big;`)() as (n: number) => string;
      const f = document.querySelector<HTMLIFrameElement>(`iframe[title="${t}"]`)!, d = f.contentDocument!, w = f.contentWindow as Window & typeof globalThis;
      const text = big(n), before = d.getElementById("stat")!.textContent, t0 = performance.now();
      const dt = new w.DataTransfer(); dt.items.add(new w.File([text], "big.conf", { type: "text/plain" }));
      for (const type of ["dragenter", "dragover", "drop"]) d.body.dispatchEvent(new w.DragEvent(type, { dataTransfer: dt, bubbles: true, cancelable: true }));
      await new Promise<void>((r) => { const iv = setInterval(() => { if (d.getElementById("stat")!.textContent !== before) { clearInterval(iv); r(); } }, 25); setTimeout(() => { clearInterval(iv); r(); }, 100_000); });
      await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
      return Math.round(performance.now() - t0);
    }, [GEN, N, title] as const);
    console.log(`${title.padEnd(18)} ${ms} ms`);
    expect(ms).toBeLessThan(20_000);
  });
}
