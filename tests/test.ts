/**
 * The Playwright `test` every spec uses: the same as @playwright/test's, plus a
 * disk cache for the big downloads that never change between runs (Pyodide from
 * jsDelivr, pySigma wheels from files.pythonhosted.org). Without it every test,
 * in its own fresh browser context, downloads them all again. PyPI's index on
 * pypi.org is not cached: it changes whenever a backend publishes a release, and
 * a stale copy makes a newly pinned version impossible to install.
 *
 * Cached under node_modules/.cache/playwright-net. Delete it to refetch.
 * PW_NET_CACHE=0 turns the cache off.
 */
import { test as base, expect, type Route } from "@playwright/test";
import { createHash } from "node:crypto";
import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";

const DIR = fileURLToPath(
  new URL("../node_modules/.cache/playwright-net/", import.meta.url),
);
const HOSTS =
  /^https:\/\/(cdn\.jsdelivr\.net|files\.pythonhosted\.org)\//;

interface Entry {
  status: number;
  headers: Record<string, string>;
}

export const test = base.extend({
  context: async ({ context }, use) => {
    if (process.env.PW_NET_CACHE !== "0") {
      await mkdir(DIR, { recursive: true });
      // context.route also sees requests made by the page's Web Workers, where Pyodide runs
      await context.route(HOSTS, (route) =>
        // A request can still be in flight when its test ends; that is not a failure
        serve(route).catch(() => {}),
      );
    }
    await use(context);
  },
});

async function serve(route: Route) {
  const request = route.request();
  if (request.method() !== "GET") return route.continue();
  const key = createHash("sha256").update(request.url()).digest("hex");
  try {
    const [meta, body] = await Promise.all([
      readFile(DIR + key + ".json", "utf8"),
      readFile(DIR + key),
    ]);
    const { status, headers } = JSON.parse(meta) as Entry;
    return route.fulfill({ status, headers, body });
  } catch {
    // Not cached yet
  }
  const response = await route.fetch();
  const body = await response.body();
  if (response.ok()) {
    const headers = response.headers();
    // The body is stored decoded, so its encoding headers no longer apply
    delete headers["content-encoding"];
    delete headers["content-length"];
    delete headers["transfer-encoding"];
    const entry: Entry = { status: response.status(), headers };
    // Write to a temporary name first so a parallel worker never reads half a file
    const tmp = `${DIR}${key}.${process.pid}.tmp`;
    await writeFile(tmp, body);
    await rename(tmp, DIR + key);
    await writeFile(DIR + key + ".json", JSON.stringify(entry));
  }
  return route.fulfill({ response, body });
}

export { expect };
