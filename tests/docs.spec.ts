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
    test("pages load and the nav moves between them", async ({ page }) => {
        await page.goto("/docs");
        await expect(page.locator("[data-test-id=docs-title]")).toHaveText("Detection engineering, by example");
        await page.locator("[data-test-id=docs-nav]").getByRole("link", { name: "Late events" }).click();
        await expect(page).toHaveURL(/\/docs\/splunk\/late-events$/);
        await expect(page.locator("[data-test-id=docs-title]")).toHaveText("Late events");
        await expect(page.locator("[data-test-id=ingest-lag]")).toBeVisible();
    });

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
    });

    test("search finds a page by its heading", async ({ page }) => {
        await page.goto("/docs");
        await page.locator("[data-test-id=docs-search]").click();
        await page.locator("[data-test-id=docs-search-input]").fill("index time");
        // Headings load on first open; wait for the match before choosing it
        await expect(page.getByRole("dialog").getByText("Search by index time instead")).toBeVisible();
        await page.keyboard.press("Enter");
        await expect(page).toHaveURL(/\/docs\/splunk\/late-events/);
    });

    test("Studio opens the example as a workspace", async ({ page }) => {
        await page.goto("/docs/first-rule");
        await page.locator("[data-test-id=open-in-studio]").first().click();
        await expect(page.locator("#siem-query-editor")).toContainText("certutil.exe", { timeout: 120000 });
    });
});
