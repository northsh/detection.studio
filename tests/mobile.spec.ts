import { test, expect, devices } from "@playwright/test";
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
