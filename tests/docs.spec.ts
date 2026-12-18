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

const PER_RULE_WITHOUT_LAG = `title: Certutil download
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: '\\certutil.exe'
    CommandLine|contains: '-urlcache'
  condition: selection
fields:
  - User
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

    test("a custom rule attribute drives each target's template", async ({ page }) => {
        await page.goto("/docs/pipelines");
        const live = page.locator("[data-test-id=live-detection]").nth(3);
        await live.scrollIntoViewIfNeeded();
        const output = live.locator("[data-test-id=live-output]");
        await expect(output).toContainText("earliest=-72h _index_earliest=-15m@m", { timeout: 120000 });

        // Without the attribute, the pipeline's default applies
        const editor = live.locator(".prism-code-editor textarea").first();
        await editor.focus();
        await page.keyboard.press("ControlOrMeta+a");
        await page.keyboard.insertText(PER_RULE_WITHOUT_LAG);
        await expect(output).toContainText("earliest=-24h");

        await live.locator("[data-test-id=live-target]").click();
        await page.getByRole("option", { name: /ecs_windows/ }).click();
        await expect(output).toContainText("from logs-windows.sysmon_operational-*");
        await expect(output).toContainText("| keep @timestamp, user.name");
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
