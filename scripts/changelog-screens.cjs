/**
 * Takes the changelog's screenshots, light and dark, for a desktop and a phone:
 *   node scripts/changelog-screens.cjs https://detection.studio labs|browser|handbook|studio
 * Needs ffmpeg. "studio" also takes the command palette and the field menu.
 */
const { chromium, devices } = require("playwright");
const { execFileSync } = require("node:child_process");
const { mkdtempSync } = require("node:fs");
const { join } = require("node:path");
const { tmpdir } = require("node:os");
const [, , site, group] = process.argv;
const tmp = mkdtempSync(join(tmpdir(), "screens-"));
const out = join(__dirname, "../public/changelogs/images");
const RULE = "https://raw.githubusercontent.com/SigmaHQ/sigma/master/rules/windows/process_creation/proc_creation_win_mshta_susp_execution.yml";
(async () => {
  const b = await chromium.launch({
    executablePath: process.env.PLAYWRIGHT_CHROMIUM_PATH,
    ...(process.env.HTTPS_PROXY ? { proxy: { server: process.env.HTTPS_PROXY, bypass: "localhost" } } : {}),
  });
  await Promise.all(
    ["light", "dark"].flatMap((theme) =>
      [false, true].map(async (phone) => {
        const c = await b.newContext({
          ignoreHTTPSErrors: true,
          colorScheme: theme,
          ...(phone
            ? { ...devices["iPhone 14"], viewport: { width: 390, height: 560 }, deviceScaleFactor: 2 }
            : { viewport: { width: 1280, height: 720 }, deviceScaleFactor: 1.5 }),
        });
        await c.addInitScript(() => {
          localStorage.setItem("dismissedReleases", '["December 2026 Release"]');
          localStorage.setItem("labs-view", '{"layout":"grid","hidden":[]}');
        });
        const p = await c.newPage();
        const shot = async (n) => {
          const name = `${n}${phone ? "-phone" : ""}-${theme}`;
          await p.screenshot({ path: join(tmp, name + ".png") });
          execFileSync("ffmpeg", [
            "-v",
            "error",
            "-y",
            "-i",
            join(tmp, name + ".png"),
            ...(phone ? [] : ["-vf", "scale=1440:-1"]),
            "-c:v",
            "libwebp",
            "-quality",
            "78",
            join(out, name + ".webp"),
          ]);
        };
        const go = (u) => p.goto(site + u, { waitUntil: "domcontentloaded", timeout: 45000 });
        try {
          if (group === "labs") {
            await go("/labs?tactic=execution,impact,credential-access&has=film");
            await p.locator("[data-test-id=labs-grid] img").first().waitFor();
            await p.waitForLoadState("networkidle");
            await p.waitForTimeout(800);
            await shot("labs");
          }
          if (group === "browser") {
            await go("/browser?ruleId=5cc2cda8-f261-4d88-a2de-e9e193c86716");
            await p.getByText("Known false positives").waitFor();
            await p.waitForTimeout(2500);
            await shot("browser");
          }
          if (group === "handbook") {
            await go("/docs/deeper/clickfix");
            const l = p.locator('[data-test-id="live-detection"]').first();
            await p.waitForTimeout(3000);
            await l.evaluate((e) => scrollTo(0, e.getBoundingClientRect().top + scrollY - 80));
            await p.waitForFunction(() => document.querySelector("[data-test-id=live-detection]").textContent.includes("RunMRU*"), null, { timeout: 60000 });
            await p.waitForTimeout(1500);
            await l.evaluate((e) => scrollTo(0, e.getBoundingClientRect().top + scrollY - 80));
            await p.waitForTimeout(1200);
            await shot("handbook");
          }
          if (group === "studio") {
            await go("/?rule=" + encodeURIComponent(RULE));
            await p.waitForFunction(() => /mshta/i.test(document.querySelector("#siem-query-editor")?.textContent ?? ""), null, { timeout: 80000 });
            await p.waitForTimeout(3500);
            await shot("studio");
            await p.keyboard.press("Control+k");
            await p.waitForTimeout(500);
            await p.keyboard.type("convert");
            await p.waitForTimeout(900);
            await shot("palette");
            await p.keyboard.press("Escape");
            await p.waitForTimeout(500);
            const f = p.locator("#siem-query-editor .token.ds-field", { hasText: /^CommandLine$/ }).first();
            const x = await f.boundingBox();
            await p.mouse.click(x.x + x.width / 2, x.y + x.height / 2);
            await p.waitForTimeout(900);
            await shot("fields");
          }
        } catch (e) {
          console.error(group, theme, phone ? "phone" : "desktop", e.message);
          process.exitCode = 1;
        }
      }),
    ),
  );
  await b.close();
})();
