import { test, expect } from "./test";

// Docs components mark themselves with data-test-id

const HERO_WITH_EXPLORER = `title: Whoami spawned by a web server
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    ParentImage|endswith:
      - '\\w3wp.exe'
      - '\\httpd.exe'
      - '\\tomcat9.exe'
      - '\\explorer.exe'
    Image|endswith: '\\whoami.exe'
  condition: selection
level: high
`;

test.describe("Docs", () => {
    test("an edited live example converts and re-tests its events", async ({ page }) => {
        await page.goto("/docs");
        const live = page.locator("[data-test-id=live-detection]").first();
        await expect(live.locator("[data-test-id=live-output]")).toContainText("whoami.exe", { timeout: 120000 });
        await expect(live.locator("[data-test-id=live-match-count]")).toContainText("1 of 3", { timeout: 60000 });

        const editor = live.locator(".prism-code-editor textarea").first();
        await editor.focus();
        await page.keyboard.press("ControlOrMeta+a");
        await page.keyboard.insertText(HERO_WITH_EXPLORER);

        await expect(live.locator("[data-test-id=live-output]")).toContainText("explorer.exe");
        await expect(live.locator("[data-test-id=live-match-count]")).toContainText("2 of 3");
        // The explorer event is marked as one to ignore, so completion drops
        await expect(live.locator("[data-test-id=live-pass-count]")).toContainText("2/3");
    });

    test("adding a rule id to a filter applies its exclusion", async ({ page }) => {
        await page.goto("/docs/pipelines/filters");
        const live = page.locator("[data-test-id=live-detection]").nth(1);
        await live.scrollIntoViewIfNeeded();
        await expect(live.locator("[data-test-id=live-pass-count]")).toContainText("1/2", { timeout: 120000 });

        await live.locator("[data-test-id=live-tab-filter]").click();
        const editor = live.locator(".prism-code-editor textarea").first();
        const fixed = (await editor.inputValue()).replace(
            "  selection:",
            "    - 8a2b3c4d-5e6f-4a1b-9c2d-3e4f5a6b7c8d\n  selection:",
        );
        await editor.focus();
        await page.keyboard.press("ControlOrMeta+a");
        await page.keyboard.insertText(fixed);
        await expect(live.locator("[data-test-id=live-output]")).toContainText("NOT");
        await expect(live.locator("[data-test-id=live-pass-count]")).toContainText("2/2");
    });

    test("a scoped example shows each target's pipeline and tests the scope", async ({ page }) => {
        await page.goto("/docs/pipelines");
        const live = page.locator("[data-test-id=live-detection]").nth(3);
        await live.scrollIntoViewIfNeeded();
        await expect(live.locator("[data-test-id=live-output]")).toContainText('host="DC*"', { timeout: 120000 });
        await expect(live.locator("[data-test-id=live-pass-count]")).toContainText("3/3", { timeout: 60000 });

        await live.locator("[data-test-id=live-target]").click();
        await page.getByRole("option", { name: /microsoft_xdr/ }).click();
        await expect(live.locator("[data-test-id=live-output]")).toContainText('DeviceName startswith "DC"');

        // The pipeline tab opens on its highlighted lines
        await live.locator("[data-test-id=live-tab-page]").first().click();
        await expect(live.locator(".focus-line").first()).toContainText("add_condition");
    });

    test("a strict pipeline fails on a misnamed field until it is fixed", async ({ page }) => {
        await page.goto("/docs/pipelines");
        const live = page.locator("[data-test-id=live-detection]").nth(1);
        await live.scrollIntoViewIfNeeded();
        await expect(live.locator("[data-test-id=live-error]")).toContainText("not mapped: Commandline", { timeout: 120000 });

        const editor = live.locator(".prism-code-editor textarea").first();
        const fixed = (await editor.inputValue()).replace("Commandline", "CommandLine");
        await editor.focus();
        await page.keyboard.press("ControlOrMeta+a");
        await page.keyboard.insertText(fixed);
        await expect(live.locator("[data-test-id=live-output]")).toContainText('process="*-urlcache*"');
    });

});
