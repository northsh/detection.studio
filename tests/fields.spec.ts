import type { Page } from "@playwright/test";
import { test, expect } from "./test";
import { fileURLToPath } from "node:url";
import { open, newRule, selectSiem, expectOutput, output, fileEditor } from "./helpers";

const EVENTS = fileURLToPath(new URL("./fixtures/events.json", import.meta.url));

const menu = (page: Page) => page.locator('[data-test-id="field-actions"]');

/**
 * Click a field in the output (the editor's textarea covers the text, so
 * click by position) and wait for its quick actions. A menu that just closed
 * blocks pointer events while it animates out, so the click is retried.
 */
async function clickField(page: Page, name: string) {
    const field = output(page).locator(".token.ds-field", { hasText: new RegExp(`^${name.replace(/\./g, "\\.")}$`) }).first();
    await expect(field).toBeVisible({ timeout: 60000 });
    await expect(async () => {
        const box = (await field.boundingBox())!;
        await page.mouse.click(box.x + box.width / 2, box.y + box.height / 2);
        await expect(menu(page)).toBeVisible({ timeout: 2000 });
    }).toPass({ timeout: 30000 });
}

/** The text selected in the focused editor, which typing replaces. */
const selection = (page: Page) =>
    page.evaluate(() => {
        const t = document.activeElement as HTMLTextAreaElement | null;
        return t?.value ? t.value.slice(t.selectionStart, t.selectionEnd) : null;
    });

/** Run a quick action that opens a file with `selected` selected, and type over it. */
async function actAndType(page: Page, action: string, selected: string, text: string) {
    await menu(page).locator(`[data-action="${action}"]`).click();
    await expect.poll(() => selection(page)).toBe(selected);
    await page.keyboard.type(text);
}

test.describe("Field quick actions", () => {
    test.use({ viewport: { width: 1440, height: 1000 } });

    test("exclude a value: the filter opens with the value selected", async ({ page }) => {
        await open(page);
        await newRule(page, /Process Creation/);
        await selectSiem(page, /^Splunk/);
        await expectOutput(page, "CommandLine=");

        await clickField(page, "CommandLine");
        await expect(menu(page)).toContainText("CommandLine");
        await actAndType(page, "exclude-other", "CHANGE_ME", "backup.ps1");
        await expectOutput(page, /NOT .*CommandLine="backup\.ps1"/);

        // A second exclusion joins the same filter
        await clickField(page, "EventID");
        await actAndType(page, "exclude-other", "CHANGE_ME", "4689");
        await expectOutput(page, /EventID=4689/);
        await expect(page.getByRole("button", { name: "new_sigma_rule_exclusions.yml" })).toHaveCount(1);
    });

    test("exclude a value seen in the sample data", async ({ page }) => {
        await open(page);
        await newRule(page, /Process Creation/);
        await expectOutput(page, "CommandLine=");
        const [chooser] = await Promise.all([page.waitForEvent("filechooser"), page.getByText("Upload Sample Data").click()]);
        await chooser.setFiles(EVENTS);

        await clickField(page, "CommandLine");
        await menu(page).locator('[data-action="exclude"]').hover();
        await page.locator('[data-action="exclude-value"]', { hasText: "run suspicious_command now" }).click();
        await expectOutput(page, /NOT CommandLine="run suspicious_command now"/);
    });

    test("rename a field: one rename pipeline, the new name selected", async ({ page }) => {
        await open(page);
        await newRule(page, /Process Creation/);
        await selectSiem(page, /^Splunk/);
        await expectOutput(page, "CommandLine=");

        await clickField(page, "CommandLine");
        await actAndType(page, "rename", "command_line", "process_cmd");
        await expectOutput(page, /process_cmd="\*suspicious_command\*"/);

        // The next rename goes to the same pipeline
        await clickField(page, "EventID");
        await actAndType(page, "rename", "event_id", "event_code");
        await expectOutput(page, /event_code=4688 process_cmd=/);
        await expect(page.getByRole("button", { name: "field_renames.yml" })).toHaveCount(1);

        // A field it already renames is edited where it is
        await clickField(page, "process_cmd");
        await actAndType(page, "rename", "process_cmd", "cmdline");
        await expectOutput(page, /cmdline="\*suspicious_command\*"/);

        // A rule from another log source gets its own step in the same file,
        // so the process_creation renames don't touch it
        await newRule(page, /Network Connection/);
        await expectOutput(page, "DestinationPort");
        await clickField(page, "DestinationPort");
        await actAndType(page, "rename", "destination_port", "dest_port");
        await expectOutput(page, /dest_port/);
        await expect(page.getByRole("button", { name: "field_renames.yml" })).toHaveCount(1);
        await expect(fileEditor(page)).toContainText("rename_windows_process_creation");
        await expect(fileEditor(page)).toContainText("rename_windows_network_connection");
    });

    test("rename a field a SIEM pipeline already renamed", async ({ page }) => {
        await open(page);
        await newRule(page, /Process Creation/);
        await selectSiem(page, "ES | QL");
        await page.locator('[data-test-id="pipeline-selector"]:visible').click();
        await page.getByText("ECS Windows", { exact: true }).click();
        await page.keyboard.press("Escape");
        await expectOutput(page, "process.command_line");

        await clickField(page, "process.command_line");
        await expect(menu(page)).toContainText("Shown as process.command_line");
        await actAndType(page, "rename", "command_line", "cmd");
        await expectOutput(page, /cmd like/);
        await expect(output(page)).not.toContainText("process.command_line");
    });

    test("remove a field from the query", async ({ page }) => {
        await open(page);
        await newRule(page, /Process Creation/);
        await selectSiem(page, /^Splunk/);
        await expectOutput(page, "CommandLine=");

        await clickField(page, "CommandLine");
        await menu(page).locator('[data-action="remove"]').click();
        await expect(output(page)).not.toContainText("CommandLine", { timeout: 120000 });
        await expectOutput(page, "EventID=4688");
        await expect(page.getByRole("button", { name: "new_sigma_rule_removed_fields.yml" })).toHaveCount(1);
    });

    test("remove a field the pipeline renamed, by its rule name", async ({ page }) => {
        await open(page);
        await newRule(page, /Process Creation/);
        await selectSiem(page, "ES | QL");
        await page.locator('[data-test-id="pipeline-selector"]:visible').click();
        await page.getByText("ECS Windows", { exact: true }).click();
        await page.keyboard.press("Escape");
        await expectOutput(page, "process.command_line");

        await clickField(page, "process.command_line");
        await menu(page).locator('[data-action="remove"]').click();
        await expect(output(page)).not.toContainText("process.command_line", { timeout: 120000 });
        await expectOutput(page, /event\.code/);
    });
});
