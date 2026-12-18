import { test, expect } from "./test";

// Docs components mark themselves with data-test-id

const ACCESS_KEY_FIXED = `title: AWS access key created
id: b267c62c-42d9-4f1b-8f64-e98c63485918
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: iam.amazonaws.com
    eventName: CreateAccessKey
  condition: selection
level: medium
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
    test("the prologue converts one rule for every target at once", async ({ page }) => {
        await page.goto("/docs");
        // Live blocks load pySigma once they scroll into view, and this one sits below the carousel
        await page.locator("[data-test-id=live-stacked]").scrollIntoViewIfNeeded();
        const outputs = page.locator("[data-test-id=live-stacked] [data-test-id=live-output]");
        await expect(outputs).toHaveCount(5);
        for (let i = 0; i < 5; i++) await expect(outputs.nth(i)).toContainText("whoami", { timeout: 120000 });
    });

    test("an edited live example converts and re-tests its events", async ({ page }) => {
        await page.goto("/docs/first-rule");
        const live = page.locator("[data-test-id=live-detection]").nth(1);
        await live.scrollIntoViewIfNeeded();
        await expect(live.locator("[data-test-id=live-output]")).toContainText("AccessKey", { timeout: 120000 });
        await expect(live.locator("[data-test-id=live-match-count]")).toContainText("3 of 3", { timeout: 60000 });
        await expect(live.locator("[data-test-id=live-unfinished]")).toBeVisible();

        const editor = live.locator(".prism-code-editor textarea").first();
        await editor.focus();
        await page.keyboard.press("ControlOrMeta+a");
        await page.keyboard.insertText(ACCESS_KEY_FIXED);

        await expect(live.locator("[data-test-id=live-output]")).toContainText("CreateAccessKey");
        await expect(live.locator("[data-test-id=live-match-count]")).toContainText("1 of 3");
        await expect(live.locator("[data-test-id=live-pass-count]")).toContainText("3/3");
        await expect(live.locator("[data-test-id=live-unfinished]")).toHaveCount(0);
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

        // The ES|QL block keeps the rule's fields, mapped to ECS
        const esql = page.locator("[data-test-id=live-detection]").nth(4);
        await esql.scrollIntoViewIfNeeded();
        const esqlOutput = esql.locator("[data-test-id=live-output]");
        await expect(esqlOutput).toContainText("from logs-windows.sysmon_operational-*", { timeout: 120000 });
        await expect(esqlOutput).toContainText("| keep @timestamp, user.name");
    });

    test("a strict pipeline fails on a misnamed field until it is fixed", async ({ page }) => {
        await page.goto("/docs/pipelines");
        const live = page.locator("[data-test-id=live-detection]").nth(1);
        await live.scrollIntoViewIfNeeded();
        await expect(live.locator("[data-test-id=live-error]")).toContainText("not mapped: CmdLine", { timeout: 120000 });

        const editor = live.locator(".prism-code-editor textarea").first();
        const fixed = (await editor.inputValue()).replace("CmdLine", "CommandLine");
        await editor.focus();
        await page.keyboard.press("ControlOrMeta+a");
        await page.keyboard.insertText(fixed);
        await expect(live.locator("[data-test-id=live-output]")).toContainText('process="*-urlcache*"');
    });

});
