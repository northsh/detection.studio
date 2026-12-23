// Check every live block on one docs page in a real browser.
// Usage (dev server running): DOCS_URL=http://localhost:5199 node scripts/docs-check.cjs /docs/some/page
// Prints, per block: the converted output (or the error) and the match / pass counts of its test events.
// Slow (Pyodide loads per page, ~1-3 min). Run it once per changed page, not in a loop.
const { chromium } = require("playwright");
(async () => {
  const base = process.env.DOCS_URL ?? "http://localhost:5199";
  const path = process.argv[2];
  const proxy = process.env.HTTPS_PROXY ? { server: process.env.HTTPS_PROXY, bypass: "localhost,127.0.0.1" } : undefined;
  // The repo's Playwright may not match the browser build in the container; fall back to the preinstalled one.
  const fs = require("fs");
  const exe = process.env.CHROMIUM_PATH ?? (fs.existsSync("/opt/pw-browsers/chromium") ? "/opt/pw-browsers/chromium" : undefined);
  const b = await chromium.launch({ ...(proxy ? { proxy } : {}), ...(exe ? { executablePath: exe } : {}) });
  const p = await b.newPage({ viewport: { width: 1440, height: 1000 } });
  const errs = [];
  p.on("pageerror", (e) => errs.push(e.message));
  await p.goto(base + path, { waitUntil: "networkidle" });
  const blocks = p.locator("[data-test-id=live-detection]");
  const n = await blocks.count();
  for (let i = 0; i < n; i++) {
    const ld = blocks.nth(i);
    await ld.scrollIntoViewIfNeeded();
    await p
      .waitForFunction(
        (el) => {
          const o = el.querySelector("[data-test-id=live-output], .live-stacked-output");
          return el.querySelector("[data-test-id=live-error]") || (o && o.querySelector(".pce-line") && !/converting|loading/i.test(el.textContent));
        },
        await ld.elementHandle(),
        { timeout: 180000 },
      )
      .catch(() => {});
    await p.waitForTimeout(1500);
    const err = await ld
      .locator("[data-test-id=live-error]")
      .textContent()
      .catch(() => null);
    const out = await ld
      .locator("[data-test-id=live-output], .live-stacked-output")
      .first()
      .textContent()
      .catch(() => "");
    console.log(`#${i}`, err ? "ERROR " + err.slice(0, 300) : out.replace(/\s+/g, " ").slice(0, 300));
    const match = await ld
      .locator("[data-test-id=live-match-count]")
      .textContent()
      .catch(() => "-");
    const pass = await ld
      .locator("[data-test-id=live-pass-count]")
      .textContent()
      .catch(() => "-");
    console.log("   match:", match, "| pass:", pass);
  }
  console.log("blocks", n, "page errors", errs.slice(0, 5));
  await b.close();
})();
