import { test, expect } from "./test";
import { fileURLToPath } from "node:url";
import { open, newRule, newPipeline, setFileContent, expectOutput } from "./helpers";

const EVENTS = fileURLToPath(new URL("./fixtures/events.json", import.meta.url));

test.describe("Studio", () => {
    // Room for the sample-data panel under the editor
    test.use({ viewport: { width: 1440, height: 1000 } });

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

});
