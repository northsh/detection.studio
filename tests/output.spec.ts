import { test, expect } from "./test";
import { open, newRule, selectSiem, expectOutput, output, setFileContent } from "./helpers";

test.describe("Output formats and backend options", () => {
    test("Splunk savedsearches format and backend options", async ({ page }) => {
        await open(page);
        await newRule(page, /Process Creation/);
        await selectSiem(page, /^Splunk/);
        await expectOutput(page, "CommandLine=");

        // Switch to the savedsearches.conf format
        await page.locator('[data-test-id="output-format"]').click();
        await page.locator('[data-format="savedsearches"]').click();
        await expectOutput(page, /^\[/m);
        await expectOutput(page, "search =");

        // Backend options: setting a time range lands in the savedsearches stanza
        await page.locator('[data-test-id="backend-options"]').click();
        const panel = page.locator('[data-test-id="backend-options-panel"]');
        await expect(panel).toBeVisible();
        const minTime = panel.locator('[data-option="min_time"] input');
        await minTime.fill("-7d");
        await minTime.press("Enter");
        await minTime.blur();
        await expectOutput(page, "dispatch.earliest_time = -7d");
        await expect(page.locator('[data-test-id="backend-options"]')).toContainText("1");

        // Back to default: the format picker remembers per SIEM
        await page.keyboard.press("Escape");
        await page.locator('[data-test-id="output-format"]').click();
        await page.locator('[data-format="default"]').click();
        await expect(output(page)).not.toContainText("search =", { timeout: 60000 });
    });

    test("ES|QL Kibana NDJSON is shown as JSON", async ({ page }) => {
        await open(page);
        await newRule(page, /Process Creation/);
        await selectSiem(page, "ES | QL");
        await expectOutput(page, /from /i);
        await page.locator('[data-test-id="output-format"]').click();
        await page.locator('[data-format="kibana_ndjson"]').click();
        await expectOutput(page, '"isTextBasedQuery": true');
    });
});

test("Cloudflare WAF converts a web rule and writes Terraform", async ({ page }) => {
    await open(page);
    await newRule(page, /Process Creation/);
    await setFileContent(page, "sigma", "title: Probe\nlogsource:\n  category: webserver\ndetection:\n  probe:\n    cs-uri-query|contains: whoami\n  condition: probe\n");
    await selectSiem(page, "Cloudflare WAF");
    await expectOutput(page, 'lower(http.request.uri.query) contains "whoami"');
    await page.locator('[data-test-id="output-format"]').click();
    await page.locator('[data-format="terraform"]').click();
    await expectOutput(page, 'resource "cloudflare_ruleset"');
});

// The output header names the target as the picker does, not a re-cased id ("Sqlite", "Esql")
test.describe("Output header", () => {
    for (const name of ["SQLite", "ES | QL", "KQL (Kusto)", "CrowdStrike Logscale", "Carbon Black", "DataDog"]) {
        test(`shows ${name}`, async ({ page }) => {
            await open(page);
            await selectSiem(page, name);
            await expect(page.locator("h3", { hasText: "SIEM Query Output" }).locator("xpath=following-sibling::p[1]")).toHaveText(name);
        });
    }
});
