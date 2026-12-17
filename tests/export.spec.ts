import { test, expect } from "@playwright/test";
import { readFile } from "node:fs/promises";
import JSZip from "jszip";
import { open, newRule, selectSiem, expectOutput } from "./helpers";

test.describe("Export", () => {
    test("converts every rule in the workspace and downloads the queries", async ({ page }) => {
        await open(page);
        await newRule(page, /Process Creation/);
        await newRule(page, /Network Connection/);
        await selectSiem(page, /^Splunk/);
        await expectOutput(page, "=");

        await page.locator('[data-test-id="export-menu"]:visible').click();
        await page.locator('[data-test-id="convert-all"]').click();
        const dialog = page.locator('[data-test-id="bulk-convert"]');
        await expect(dialog).toContainText("To Splunk");

        await dialog.locator('[data-test-id="bulk-run"]').click();
        const summary = dialog.locator('[data-test-id="bulk-summary"]');
        await expect(summary).toHaveText(/^\d+ converted/, { timeout: 120000 });
        const converted = Number((await summary.textContent())!.match(/^(\d+)/)![1]);
        expect(converted).toBeGreaterThanOrEqual(2);
        await expect(dialog.locator('[data-status="ok"]')).toHaveCount(converted);

        // One SPL file with every query
        const [single] = await Promise.all([
            page.waitForEvent("download"),
            dialog.locator('[data-test-id="bulk-download-file"]').click(),
        ]);
        expect(single.suggestedFilename()).toBe("splunk_default.spl");
        const text = await readFile((await single.path())!, "utf8");
        expect(text).toContain("```Example Sigma Rule```");

        // A zip with a file per rule and a README
        const [archive] = await Promise.all([
            page.waitForEvent("download"),
            dialog.locator('[data-test-id="bulk-download-zip"]').click(),
        ]);
        const zip = await JSZip.loadAsync(await readFile((await archive.path())!));
        const names = Object.keys(zip.files);
        expect(names).toContain("README.md");
        expect(names.filter((n) => n.endsWith(".spl"))).toHaveLength(converted);
    });

    test("exports the workspace files for sigma-cli", async ({ page }) => {
        await open(page);
        await newRule(page, /Process Creation/);
        await page.locator('[data-test-id="export-menu"]:visible').click();
        const [archive] = await Promise.all([
            page.waitForEvent("download"),
            page.getByRole("menuitem", { name: /Workspace files/ }).click(),
        ]);
        expect(archive.suggestedFilename()).toBe("detection_studio_export.zip");
        const zip = await JSZip.loadAsync(await readFile((await archive.path())!));
        expect(Object.keys(zip.files)).toEqual(expect.arrayContaining(["README.md", "rules/"]));
        expect(Object.keys(zip.files).some((n) => n.startsWith("rules/") && n.endsWith(".yaml"))).toBe(true);
    });
});
