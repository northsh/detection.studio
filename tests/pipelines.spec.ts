import { test, expect } from "@playwright/test";
import { open, newRule, newPipeline, selectSiem, expectOutput, fileEditor } from "./helpers";

test.describe("Pipelines", () => {
    test("the New menu creates a SIEM-specific pipeline example", async ({ page }) => {
        await open(page);
        await newRule(page, /Process Creation/);
        await selectSiem(page, /^Splunk/);
        await newPipeline(page, "splunk-stats");
        await expect(page.getByText("splunk_stats_pipeline").first()).toBeVisible();
        await expect(page.locator('[data-test-id="pipeline-problems"]')).toContainText("Pipeline looks valid");
        await expectOutput(page, "| stats");
    });

    test("a built-in pipeline can be copied and edited", async ({ page }) => {
        await open(page);
        await newRule(page, /Process Creation/);
        await selectSiem(page, /^Splunk/);
        await expectOutput(page, "CommandLine=");

        await page.locator('[data-test-id="pipeline-selector"]:visible').click();
        await page.locator('[data-eject="splunk_windows"]').click();
        await expect(page.getByText("splunk_windows_pipeline").first()).toBeVisible({ timeout: 60000 });

        const editor = fileEditor(page).locator("textarea");
        await expect(page.locator('[data-test-id="pipeline-problems"]')).toContainText("Pipeline looks valid");
        await expect(fileEditor(page)).toContainText("# Ejected from the built-in 'splunk_windows' pipeline");

        // Break it: the problems panel names the mistake and jumps to it
        await editor.focus();
        await page.keyboard.press("ControlOrMeta+End");
        await page.keyboard.type("\nfinalizer: []\n");
        const problems = page.locator('[data-test-id="pipeline-problems"]');
        await expect(problems).toContainText("1 error");
        await expect(problems).toContainText("Unknown pipeline key 'finalizer'. Did you mean 'finalizers'?");
    });

    test("type-aware completions in a pipeline", async ({ page }) => {
        await open(page);
        await newPipeline(page, "rename-fields");
        const editor = fileEditor(page).locator("textarea");
        await editor.focus();
        await page.keyboard.press("ControlOrMeta+a");
        await page.keyboard.type("name: test\ntransformations:\n  - type: cas");
        await expect(page.locator(".pce-ac-tooltip")).toContainText("case");
        await page.keyboard.press("Enter");
        // The type's own parameters are offered once it is set
        await page.keyboard.press("ControlOrMeta+a");
        await page.keyboard.insertText("name: test\ntransformations:\n  - type: case\n    ");
        await page.keyboard.type("met");
        await expect(page.locator(".pce-ac-tooltip")).toContainText("method");
    });
});
