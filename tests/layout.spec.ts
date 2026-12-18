import type { Locator } from "@playwright/test";
import { test, expect } from "./test";
import { fileURLToPath } from "node:url";
import { open, newRule, newPipeline, fileEditor, setFileContent, expectOutput } from "./helpers";

const EVENTS = fileURLToPath(new URL("./fixtures/events.json", import.meta.url));

/** Whether `inner` lies wholly inside `outer` on screen. */
async function within(inner: Locator, outer: Locator) {
    const [a, b] = [await inner.boundingBox(), await outer.boundingBox()];
    if (!a || !b) return false;
    return a.y >= b.y - 1 && a.y + a.height <= b.y + b.height + 1 && a.height > 0;
}

// A 1440x720 laptop screen: the default viewport, kept explicit on purpose.
test.describe("Layout on a short screen", () => {
    test.use({ viewport: { width: 1440, height: 720 } });

    test("the rule editor scrolls only as far as its text", async ({ page }) => {
        await open(page);
        await newRule(page, /Process Creation/);
        const editor = fileEditor(page);
        await expect(editor).toContainText("Example Sigma Rule");

        // Indent guides once stretched the editor to thousands of pixels.
        const { scroll, text, client } = await editor.evaluate((el) => ({
            scroll: el.scrollHeight,
            client: el.clientHeight,
            text: [...el.querySelectorAll(".pce-line")].reduce((h, l) => h + l.getBoundingClientRect().height, 0),
        }));
        expect(scroll).toBeLessThanOrEqual(Math.max(client, text + 120));

        // Scrolling to the end shows the last line, not empty space
        await editor.evaluate((el) => (el.scrollTop = el.scrollHeight));
        await expect.poll(() => within(editor.locator(".pce-line").last(), editor)).toBe(true);
    });

    test("the sample-data summary and its buttons can be reached", async ({ page }) => {
        await open(page);
        await newRule(page, /Process Creation/);
        await expectOutput(page, "suspicious_command");

        const [chooser] = await Promise.all([page.waitForEvent("filechooser"), page.getByText("Upload Sample Data").click()]);
        await chooser.setFiles(EVENTS);

        await newPipeline(page, "rename-fields");
        await setFileContent(
            page,
            "pipeline",
            "name: Strict\ntransformations:\n  - type: strict_field_mapping_failure\n",
            "strict_pipeline",
        );
        const panel = page.locator('[data-test-id="sample-data"]');
        const notice = panel.locator('[data-test-id="unsupported-pipelines"]');
        await expect(notice).toBeAttached({ timeout: 60000 });

        // Every part of the summary can be scrolled fully into view
        for (const target of [notice.getByRole("button", { name: "Details" }), panel.getByText("Records", { exact: true })]) {
            await target.scrollIntoViewIfNeeded();
            await expect.poll(() => within(target, panel)).toBe(true);
        }
        await notice.getByRole("button", { name: "Details" }).click();
        await expect(page.getByRole("dialog")).toContainText("strict_pipeline");
    });
});
