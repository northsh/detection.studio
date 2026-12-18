import { test, expect } from "./test";
import { open, newRule, newPipeline, selectSiem, expectOutput } from "./helpers";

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

});
