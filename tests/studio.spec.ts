import { test, expect } from "./test";
import { fileURLToPath } from "node:url";
import { open, newRule, newPipeline, fileEditor, setFileContent, expectOutput, selectSiem } from "./helpers";

const EVENTS = fileURLToPath(new URL("./fixtures/events.json", import.meta.url));

test.describe("Studio", () => {
    // Room for the sample-data panel under the editor
    test.use({ viewport: { width: 1440, height: 1000 } });

    test("pages load without errors", async ({ page }) => {
        const errors: string[] = [];
        page.on("pageerror", (e) => errors.push(e.message));
        for (const path of ["/", "/browser", "/settings"]) {
            await open(page, path);
        }
        expect(errors).toEqual([]);
    });

    test("the changelog opens with inline, muted videos", async ({ page }) => {
        await page.goto("/", { waitUntil: "networkidle" });
        const dialog = page.getByRole("dialog");
        await expect(dialog).toContainText("What's New");
        await dialog.getByRole("button", { name: /May 2026 Release/ }).click();
        const video = dialog.locator(".changelog-content video").first();
        await expect(video).toBeAttached();
        await expect(video).toHaveAttribute("playsinline", /.*/);
        await expect(video).toHaveAttribute("muted", /.*/);
    });

    test("editor tabs switch between open files", async ({ page }) => {
        await open(page);
        await newRule(page, /Process Creation/);
        await newRule(page, /Network Connection/);
        await expect(fileEditor(page)).toContainText("Example Network Connection Rule");
        const tabs = page.getByRole("tab");
        await tabs.first().click();
        await expect(tabs.first()).toHaveAttribute("data-state", "active");
        await expect(fileEditor(page)).toContainText("Example Sigma Rule");
        await tabs.nth(1).click();
        await expect(fileEditor(page)).toContainText("Example Network Connection Rule");
    });

    test("sample data: result tabs and the skipped-pipeline notice", async ({ page }) => {
        await open(page);
        await newRule(page, /Process Creation/);
        await expectOutput(page, "suspicious_command");

        const [chooser] = await Promise.all([page.waitForEvent("filechooser"), page.getByText("Upload Sample Data").click()]);
        await chooser.setFiles(EVENTS);
        for (const name of ["Matches", "Raw", "Summary"]) {
            const tab = page.getByRole("tab", { name: new RegExp(name) });
            await tab.click();
            await expect(tab).toHaveAttribute("data-state", "active");
        }

        // A pipeline step rsigma cannot run is skipped for sample data, with a notice
        await newPipeline(page, "rename-fields");
        await setFileContent(
            page,
            "pipeline",
            "name: Strict\ntransformations:\n  - type: strict_field_mapping_failure\n",
            "strict_pipeline",
        );
        const notice = page.locator('[data-test-id="unsupported-pipelines"]');
        await expect(notice).toBeVisible({ timeout: 60000 });
        await page.getByRole("button", { name: "Details" }).click();
        await expect(page.getByRole("dialog")).toContainText("strict_pipeline");
    });

    test("the sidebar suggests docs for the target and the rule", async ({ page }) => {
        await open(page);
        const docs = page.locator('[data-test-id="sidebar-doc"]');
        await expect(docs.first()).toHaveText("Splunk");

        await selectSiem(page, "ES | QL");
        await expect(docs.first()).toHaveText("Elastic");

        await newRule(page, /Process Creation/);
        await setFileContent(page, "sigma", "title: t\nlogsource:\n  category: webserver\ndetection:\n  s:\n    c-ip|cidr: 10.0.0.0/8\n  condition: s\n");
        await expect(docs.filter({ hasText: "Cloudflare WAF" })).toHaveCount(1);
        await docs.filter({ hasText: "Cloudflare WAF" }).click();
        await expect(page).toHaveURL(/\/docs\/edge\/cloudflare$/);
    });
});

// The inline script in index.html sets the theme before any module loads, so a dark page never flashes white
test.describe("Theme before first paint", () => {
    for (const [scheme, stored, expected] of [
        ["dark", null, "dark"],
        ["light", null, "light"],
        ["dark", "light", "light"],
        ["light", "dark", "dark"],
        ["dark", "system", "dark"],
    ] as const) {
        test(`system ${scheme}, saved ${stored ?? "nothing"}: ${expected}`, async ({ page }) => {
            await page.emulateMedia({ colorScheme: scheme });
            if (stored) await page.addInitScript((theme) => localStorage.setItem("settings", JSON.stringify({ theme })), stored);
            // No app code runs: only the inline script can set the class
            await page.route(/\.(ts|js|vue|mjs)(\?.*)?$/, (route) => route.abort());
            await page.goto("/docs", { waitUntil: "domcontentloaded" });
            await expect(page.locator("html")).toHaveClass(new RegExp(`\\b${expected}\\b`));
        });
    }
});
