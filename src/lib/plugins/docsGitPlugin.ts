/**
 * Build-time data for "last updated" lines and the changelog page.
 *
 * `virtual:docs-git`: each docs page's first and latest commit dates, keyed by
 * docs path ("deeper/dcsync", "" for /docs), from `git log --follow` on its
 * markdown file. Read once per build. A page with no history (no git, an
 * uncommitted file) gets no entry, and in a shallow clone a date that comes
 * from the shallow boundary commit is dropped: that commit only looks like it
 * added every file. CI checks out with fetch-depth 0 so the history is whole.
 *
 * `virtual:app-releases`: the app's release notes from public/changelogs
 * (manifest order, newest first) with each file's markdown, so the docs
 * changelog prerenders them instead of fetching them in the browser.
 */
import { execFile } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { promisify } from "node:util";
import type { Plugin } from "vite";

const run = promisify(execFile);

const GIT_ID = "virtual:docs-git";
const RELEASES_ID = "virtual:app-releases";

export interface PageDates {
  /** ISO date of the commit that added the page */
  created?: string;
  /** ISO date of the latest commit that changed the page */
  updated?: string;
}

/** `git log` arguments: every commit touching the pages, newest first, with renames. */
export const LOG_ARGS = ["log", "--relative", "-M", "--name-status", "--format=@@ %H %aI", "--", "."];

/**
 * Turn `git log --relative -M --name-status --format="@@ %H %aI"` output
 * (newest first, paths relative to the pages folder) into each page's dates,
 * keyed by its current file name. Renames are followed back, as
 * `git log --follow` does. `files` are the pages that exist now.
 *
 * Commits in `boundary` are a shallow clone's grafted roots. They look as if
 * they added every file, so their dates are skipped, and a page gets a
 * `created` date only from the commit that really added it.
 */
export function parseGitLog(output: string, files: readonly string[], boundary: ReadonlySet<string> = new Set()): Record<string, PageDates> {
  // The name each page had at the point in history being read
  const alias = new Map(files.map((f) => [f, f]));
  const dates: Record<string, PageDates> = {};
  let sha = "";
  let date = "";
  for (const line of output.split("\n")) {
    const head = line.match(/^@@ ([0-9a-f]{7,64}) (\d{4}-\d{2}-\d{2}T\S+)$/);
    if (head) {
      [, sha, date] = head;
      continue;
    }
    const [status, from, to] = line.split("\t");
    if (!status || !from || !date) continue;
    const path = status.startsWith("R") ? to : from;
    const page = path === undefined ? undefined : alias.get(path);
    if (page === undefined) continue;
    if (status === "D") {
      // An older file at this path, deleted before the page was added
      alias.delete(path!);
      continue;
    }
    alias.delete(path!);
    if (status.startsWith("R")) alias.set(from, page);
    else if (status !== "A") alias.set(path!, page);
    if (boundary.has(sha)) continue;
    const d = (dates[page] ??= {});
    d.updated ??= date;
    if (status === "A") d.created = date;
  }
  return dates;
}

/** The shallow clone's boundary commits (empty for a full clone). */
export function parseShallowFile(contents: string): Set<string> {
  return new Set(
    contents
      .split("\n")
      .map((s) => s.trim())
      .filter(Boolean),
  );
}

/** "deeper/dcsync.md" → "deeper/dcsync"; "index.md" → "" (as routed under /docs) */
const docsPath = (file: string) => file.replace(/\.md$/, "").replace(/(^|\/)index$/, "");

function markdownFiles(dir: string, root = dir): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) return markdownFiles(full, root);
    return entry.name.endsWith(".md") ? [relative(root, full).split(sep).join("/")] : [];
  });
}

async function git(args: string[], cwd: string): Promise<string> {
  const { stdout } = await run("git", args, { cwd, maxBuffer: 64 * 1024 * 1024 });
  return stdout;
}

/** Every page's dates, keyed by docs path. {} when git or the history is unavailable. */
export async function readPageDates(pagesDir: string): Promise<Record<string, PageDates>> {
  try {
    const shallowPath = (await git(["rev-parse", "--path-format=absolute", "--git-path", "shallow"], pagesDir)).trim();
    const boundary = existsSync(shallowPath) ? parseShallowFile(readFileSync(shallowPath, "utf8")) : new Set<string>();
    const files = markdownFiles(pagesDir);
    const byFile = parseGitLog(await git(LOG_ARGS, pagesDir), files, boundary);
    return Object.fromEntries(
      Object.entries(byFile)
        .map(([file, d]) => [docsPath(file), d] as const)
        .sort(([a], [b]) => a.localeCompare(b)),
    );
  } catch {
    return {};
  }
}

export interface AppRelease {
  version: string;
  date: string;
  markdown: string;
}

export function readReleases(changelogDir: string): AppRelease[] {
  try {
    const manifest = JSON.parse(readFileSync(join(changelogDir, "manifest.json"), "utf8")) as {
      releases: { version: string; date: string; file: string }[];
    };
    return manifest.releases.map((r) => ({
      version: r.version,
      date: r.date,
      markdown: readFileSync(join(changelogDir, r.file), "utf8"),
    }));
  } catch {
    return [];
  }
}

export default function docsGitPlugin(pagesDir: string, changelogDir: string): Plugin {
  const resolvedGit = "\0" + GIT_ID;
  const resolvedReleases = "\0" + RELEASES_ID;
  let dates: Promise<Record<string, PageDates>> | undefined;
  return {
    name: "docs-git",
    buildStart() {
      dates ??= readPageDates(pagesDir);
    },
    resolveId: (id) => (id === GIT_ID ? resolvedGit : id === RELEASES_ID ? resolvedReleases : undefined),
    async load(id) {
      if (id === resolvedGit) return `export default ${JSON.stringify(await (dates ??= readPageDates(pagesDir)))};`;
      if (id === resolvedReleases) {
        this.addWatchFile(join(changelogDir, "manifest.json"));
        return `export default ${JSON.stringify(readReleases(changelogDir))};`;
      }
    },
  };
}
