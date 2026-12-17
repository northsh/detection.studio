import { test, expect, type Page } from "@playwright/test";
import { open, newRule, selectSiem, expectOutput, output } from "./helpers";

/**
 * Click a field in the output (the editor's textarea covers the text, so
 * click by position) and wait for the field popover. A menu that just closed
 * blocks pointer events while it animates out, so the click is retried.
 */
async function clickField(page: Page, name: string) {
    const field = output(page).locator(".token.ds-field", { hasText: new RegExp(`^${name.replace(/\./g, "\\.")}$`) }).first();
    await expect(field).toBeVisible({ timeout: 60000 });
    const popover = page.locator('[data-test-id="field-exclude"]');
    await expect(async () => {
        const box = (await field.boundingBox())!;
        await page.mouse.click(box.x + box.width / 2, box.y + box.height / 2);
        await expect(popover).toBeVisible({ timeout: 2000 });
    }).toPass({ timeout: 30000 });
}

test.describe("Clickable output fields", () => {
    test.use({ viewport: { width: 1440, height: 1000 } });

    test("excludes a value of a clicked field through a Sigma filter", async ({ page }) => {
        await open(page);
        await newRule(page, /Process Creation/);
        await selectSiem(page, /^Splunk/);
        await expectOutput(page, "CommandLine=");

        await clickField(page, "CommandLine");
        const popover = page.locator('[data-test-id="field-exclude"]');
        await expect(popover).toContainText("Exclude events where CommandLine");
        await popover.getByLabel("How to match").click();
        await page.getByRole("option", { name: "contains" }).click();
        await popover.getByLabel("Value to exclude").fill("backup.ps1");
        await popover.locator('[data-test-id="field-exclude-add"]').click();

        // The filter is applied to the query, and a second exclusion joins the same filter
        await expectOutput(page, /NOT .*CommandLine="\*backup\.ps1\*"/);
        await expect(page.getByText("new_sigma_rule_exclusions").first()).toBeVisible();
        await clickField(page, "EventID");
        await popover.getByLabel("Value to exclude").fill("4689");
        await popover.getByLabel("Value to exclude").press("Enter");
        await expectOutput(page, /EventID=4689/);
        await expect(page.getByRole("button", { name: "new_sigma_rule_exclusions.yml" })).toHaveCount(1);
    });

    test("shows the rule's field name when a pipeline renamed it", async ({ page }) => {
        await open(page);
        await newRule(page, /Process Creation/);
        await selectSiem(page, "ES | QL");
        await page.locator('[data-test-id="pipeline-selector"]:visible').click();
        await page.getByText("ECS Windows", { exact: true }).click();
        await page.keyboard.press("Escape");
        await expectOutput(page, "process.command_line");

        await clickField(page, "process.command_line");
        const popover = page.locator('[data-test-id="field-exclude"]');
        await expect(popover).toContainText("Exclude events where CommandLine");
        await expect(popover).toContainText("Shown as process.command_line in the query");
    });

    test("removes a clicked field from the query with a pipeline", async ({ page }) => {
        await open(page);
        await newRule(page, /Process Creation/);
        await selectSiem(page, /^Splunk/);
        await expectOutput(page, "CommandLine=");

        await clickField(page, "CommandLine");
        await page.locator('[data-test-id="field-remove"]').click();
        await expect(output(page)).not.toContainText("CommandLine", { timeout: 120000 });
        await expectOutput(page, "EventID=4688");
        await expect(page.getByRole("button", { name: "new_sigma_rule_removed_fields.yml" })).toHaveCount(1);
    });

    test("removes a field the pipeline renamed, by its rule name", async ({ page }) => {
        await open(page);
        await newRule(page, /Process Creation/);
        await selectSiem(page, "ES | QL");
        await page.locator('[data-test-id="pipeline-selector"]:visible').click();
        await page.getByText("ECS Windows", { exact: true }).click();
        await page.keyboard.press("Escape");
        await expectOutput(page, "process.command_line");

        await clickField(page, "process.command_line");
        await page.locator('[data-test-id="field-remove"]').click();
        await expect(output(page)).not.toContainText("process.command_line", { timeout: 120000 });
        await expectOutput(page, /event\.code/);
    });
});
