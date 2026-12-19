// Renders the HTML mock-ups in docs-assets/screens/<page>/<name>.html to
// public/images/docs/<page>/<name>.png at 2x, cropped to the #screen element.
// Usage: node scripts/render-screens.cjs [page ...]   (no args renders all)
const { chromium } = require("playwright");
const fs = require("node:fs");
const path = require("node:path");

const root = path.join(__dirname, "..");
const src = path.join(root, "docs-assets/screens");
const out = path.join(root, "public/images/docs");

(async () => {
  const only = process.argv.slice(2);
  const pages = fs.readdirSync(src, { withFileTypes: true }).filter((d) => d.isDirectory() && (!only.length || only.includes(d.name)));
  // A project-pinned Playwright may not match the browsers installed on the machine:
  // fall back to the shared Chromium (PLAYWRIGHT_CHROMIUM or /opt/pw-browsers/chromium).
  const fallback = process.env.PLAYWRIGHT_CHROMIUM ?? "/opt/pw-browsers/chromium";
  const browser = await chromium.launch().catch(() => chromium.launch({ executablePath: fallback }));
  for (const dir of pages) {
    for (const file of fs.readdirSync(path.join(src, dir.name)).filter((f) => f.endsWith(".html"))) {
      const html = path.join(src, dir.name, file);
      const width = Number((/<meta name="screen-width" content="(\d+)"/.exec(fs.readFileSync(html, "utf8")) ?? [])[1] ?? 760);
      const page = await browser.newPage({ viewport: { width, height: 900 }, deviceScaleFactor: 2 });
      await page.goto("file://" + html);
      await page.waitForLoadState("networkidle");
      fs.mkdirSync(path.join(out, dir.name), { recursive: true });
      const dest = path.join(out, dir.name, file.replace(/\.html$/, ".png"));
      await page.locator("#screen").screenshot({ path: dest });
      console.log(path.relative(root, dest));
      await page.close();
    }
  }
  await browser.close();
})();
