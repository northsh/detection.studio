import { defineConfig, devices } from "@playwright/test";

const port = process.env.PLAYWRIGHT_PORT ?? "5173";
// PLAYWRIGHT_PREVIEW=1 tests the production build in dist/ (CI builds it once
// and reuses it for the deploy) instead of the dev server.
const preview = !!process.env.PLAYWRIGHT_PREVIEW;

export default defineConfig({
    testDir: "./tests",
    timeout: 180 * 1000,
    expect: {
        timeout: 30000,
    },
    fullyParallel: true,
    forbidOnly: !!process.env.CI,
    retries: process.env.CI ? 2 : 0,
    // GitHub-hosted runners have 4 cores
    workers: process.env.CI ? 4 : undefined,
    reporter: process.env.CI ? [["github"], ["html", { open: "never" }]] : "html",
    use: {
        baseURL: `http://localhost:${port}`,
        trace: "on-first-retry",
        // Use a preinstalled Chromium (e.g. in a container) instead of the
        // one matching this Playwright release.
        launchOptions: process.env.PLAYWRIGHT_CHROMIUM_PATH
            ? { executablePath: process.env.PLAYWRIGHT_CHROMIUM_PATH }
            : {},
    },
    projects: [
        {
            name: "chromium",
            use: { ...devices["Desktop Chrome"] },
        },
        // {
        //   name: "firefox",
        //   use: { ...devices["Desktop Firefox"] },
        // },
        // {
        //   name: "webkit",
        //   use: { ...devices["Desktop Safari"] },
        // },
    ],
    webServer: {
        command: preview ? `bunx vite preview --port ${port} --strictPort` : `bunx vite --port ${port} --strictPort`,
        url: `http://localhost:${port}`,
        reuseExistingServer: !process.env.CI,
        timeout: 120 * 1000,
        stdout: "pipe",
        stderr: "pipe",
    },
});
