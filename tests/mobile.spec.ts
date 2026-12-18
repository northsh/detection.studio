import { readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { devices } from "@playwright/test";
import { test, expect } from "./test";
import { open, swipe, fileEditor } from "./helpers";

// iPhone 15 metrics on Chromium (the device's own browser type can't change per file)
const { defaultBrowserType: _unused, ...iPhone } = devices["iPhone 15"];
test.use(iPhone);

test.describe("Mobile", () => {
    test("the SIEM picker scrolls by touch", async ({ page }) => {
        await open(page);
        await page.getByRole("combobox").first().tap();
        const list = page.locator("[data-siem-list]");
        await expect(list).toBeVisible();
        const box = (await list.boundingBox())!;
        for (let i = 0; i < 6; i++) await swipe(page, box.x + box.width / 2, box.y + box.height * 0.8, -box.height * 0.6);
        await expect.poll(() => list.evaluate((e) => e.scrollTop)).toBeGreaterThan(0);
        await page.getByRole("option", { name: "VictoriaLogs" }).tap();
        await expect(page.getByRole("combobox").first()).toContainText("VictoriaLogs");
    });

    test("the rules browser opens rules in a slide-up drawer", async ({ page }) => {
        await open(page, "/browser");
        await page.locator('[data-test-id="rule-item"]').first().tap();
        const drawer = page.locator("[data-slot=drawer-content]");
        await expect(drawer).toBeVisible();
        await page.getByRole("button", { name: "Close rule details" }).tap();
        await expect(drawer).toBeHidden();
    });

    test("pipeline examples fit the screen and can be picked", async ({ page }) => {
        await open(page);
        await page.locator('[data-test-id="new-sigma-rule"]').tap();
        await page.getByRole("menuitem", { name: "Sigma Pipeline" }).tap();
        const menu = page.locator('[data-test-id="pipeline-examples"]');
        await expect(menu).toBeVisible();
        const box = (await menu.boundingBox())!;
        expect(box.y + box.height).toBeLessThanOrEqual(page.viewportSize()!.height + 1);
        const last = menu.locator("[data-example]").last();
        await last.scrollIntoViewIfNeeded();
        await last.tap();
        await expect(page.getByText(/_pipeline/).first()).toBeVisible();
    });

    test("editor tabs switch by tap", async ({ page }) => {
        await open(page);
        for (const template of [/Process Creation/, /Network Connection/]) {
            await page.locator('[data-test-id="new-sigma-rule"]').tap();
            await page.getByRole("menuitem", { name: "Sigma Rule", exact: true }).tap();
            await page.getByRole("menuitem", { name: template }).first().tap();
        }
        const tabs = page.getByRole("tab");
        await tabs.first().tap();
        await expect(tabs.first()).toHaveAttribute("data-state", "active");
        await expect(fileEditor(page)).toContainText("Example Sigma Rule");
    });
});

test.describe("Mobile field actions", () => {
    test("rename field keeps the page in place and shows the selection", async ({ page }) => {
        await open(page);
        await page.locator('[data-test-id="new-sigma-rule"]').tap();
        await page.getByRole("menuitem", { name: "Sigma Rule", exact: true }).tap();
        await page.getByRole("menuitem", { name: /Process Creation/ }).first().tap();

        const field = page.locator("#siem-query-editor .token.ds-field", { hasText: /^CommandLine$/ }).first();
        await expect(field).toBeVisible({ timeout: 120000 });
        const menu = page.locator('[data-test-id="field-actions"]');
        await expect(async () => {
            const box = (await field.boundingBox())!;
            await page.mouse.click(box.x + box.width / 2, box.y + box.height / 2);
            await expect(menu).toBeVisible({ timeout: 2000 });
        }).toPass({ timeout: 30000 });
        await menu.locator('[data-action="rename"]').click();

        await expect
            .poll(() =>
                page.evaluate(() => {
                    const t = document.activeElement as HTMLTextAreaElement | null;
                    return t?.value ? t.value.slice(t.selectionStart, t.selectionEnd) : null;
                }),
            )
            .toBe("command_line");

        const state = await page.evaluate(() => {
            const ed = document.querySelector('[role="tabpanel"][data-state="active"] .prism-code-editor')!;
            const box = ed.getBoundingClientRect();
            // Nothing around the editor may be scrolled sideways (iOS follows the caret into any scrollable box)
            const sideways: string[] = [];
            for (let e = ed.parentElement; e; e = e.parentElement) {
                const before = e.scrollLeft;
                e.scrollLeft = 2000;
                if (e.scrollLeft > 0) sideways.push(e.className.slice(0, 60));
                e.scrollLeft = before;
            }
            return { left: box.left, right: box.right, width: innerWidth, sideways };
        });
        expect(state.sideways).toEqual([]);
        // The file list collapses so the editor gets the full width
        expect(state.left).toBeGreaterThanOrEqual(0);
        expect(state.right - state.left).toBeGreaterThan(state.width * 0.8);
        await expect(fileEditor(page)).toContainText("command_line");
    });
});

// Every docs page, from the markdown files, as its route ("splunk/index.md" → "/docs/splunk")
const DOCS_ROUTES = readdirSync(fileURLToPath(new URL("../src/docs/pages", import.meta.url)), { recursive: true })
    .map(String)
    .filter((f) => f.endsWith(".md"))
    .map((f) => "/docs/" + f.replace(/\\/g, "/").replace(/\.md$/, "").replace(/(^|\/)index$/, ""))
    .map((r) => r.replace(/\/$/, ""))
    .sort();

test.describe("Docs on a phone", () => {
    for (const width of [393, 320]) {
        test(`no page is wider than a ${width}px screen`, async ({ page }) => {
            await page.setViewportSize({ width, height: 800 });
            const wide: string[] = [];
            for (const route of DOCS_ROUTES) {
                await page.goto(route);
                await expect(page.locator("[data-test-id=docs-title]")).toBeVisible();
                const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
                if (overflow > 0) wide.push(`${route} (+${overflow}px)`);
            }
            expect(wide, "pages that scroll sideways").toEqual([]);
        });
    }
});
