import { expect, type Page } from "@playwright/test";

/** Every release the changelog dialog knows about, so it stays closed. */
const RELEASES = ["December 2026 Release", "May 2026 Release", "December 2025 Release", "Initial Release"];

/** Open a page with the changelog dismissed and wait for it to settle. */
export async function open(page: Page, path = "/") {
    await page.addInitScript((releases) => {
        localStorage.setItem("dismissedReleases", JSON.stringify(releases));
    }, RELEASES);
    await page.goto(path, { waitUntil: "networkidle", timeout: 60000 });
}

/** Pick a target from the SIEM selector by its option label. */
export async function selectSiem(page: Page, label: string | RegExp) {
    await page.getByRole("combobox").first().click();
    await page.getByRole("option", { name: label }).first().click();
}

/** Create a rule from a built-in template (e.g. "Process Creation"). */
export async function newRule(page: Page, template: string | RegExp) {
    await page.locator('[data-test-id="new-sigma-rule"]').click();
    await page.getByRole("menuitem", { name: "Sigma Rule", exact: true }).hover();
    await page.getByRole("menuitem", { name: template }).first().click();
}

/** Create a pipeline from one of the "New → Sigma Pipeline" examples. */
export async function newPipeline(page: Page, example: string) {
    await page.locator('[data-test-id="new-sigma-rule"]').click();
    await page.getByRole("menuitem", { name: "Sigma Pipeline" }).hover();
    await page.locator(`[data-test-id="pipeline-examples"] [data-example="${example}"]`).click();
}

export const output = (page: Page) => page.locator("#siem-query-editor");

/** Wait for the converted query (Pyodide can take a while on CI). */
export async function expectOutput(page: Page, text: string | RegExp) {
    await expect(output(page)).toContainText(text, { timeout: 120000 });
}

/** The editor of the open file (not the read-only output). */
export const fileEditor = (page: Page) => page.locator('[role="tabpanel"][data-state="active"] .prism-code-editor');

/** Swipe with a real touch gesture (Chrome DevTools Protocol), for touch scrolling checks. */
export async function swipe(page: Page, x: number, y: number, dy: number) {
    const cdp = await page.context().newCDPSession(page);
    await cdp.send("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [{ x, y }] });
    const steps = 12;
    for (let i = 1; i <= steps; i++) {
        await cdp.send("Input.dispatchTouchEvent", { type: "touchMove", touchPoints: [{ x, y: y + (dy * i) / steps }] });
        await page.waitForTimeout(16);
    }
    await cdp.send("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
    await cdp.detach();
}

/** Replace a file's content through the workspace store (faster and steadier than typing). */
export async function setFileContent(page: Page, type: string, content: string, name?: string) {
    await page.evaluate(
        ([type, content, name]) => {
            const app = (document.querySelector("#app") as unknown as { __vue_app__: { config: { globalProperties: { $pinia: { _s: Map<string, unknown> } } } } }).__vue_app__;
            const stores = [...app.config.globalProperties.$pinia._s.values()] as { currentWorkspace?: { fileStore: () => { files: { type: string; content: string; name: string }[] } } }[];
            const fs = stores.find((s) => s.currentWorkspace)!.currentWorkspace!.fileStore();
            const file = [...fs.files].reverse().find((f) => f.type === type)!;
            file.content = content;
            if (name) file.name = name;
        },
        [type, content, name ?? ""] as const,
    );
}
