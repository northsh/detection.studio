/**
 * The recordings a technique page links to in Labs. `<LabsRecordings tests="T1490-5 T1490-3" />` on a
 * line of its own becomes a table when the page is compiled (vite.config.ts) and in its markdown copy
 * (docsMarkdownPlugin.ts). Tests are picked by hand: a technique ID covers tests that have nothing to do
 * with the page (T1685 has 48 here). A test that Labs doesn't have stops the build.
 */
import { readFileSync } from "node:fs";

interface RecordedTest {
  id: string;
  name: string;
  rules: number;
  level?: string;
  seconds?: number;
}

let byId: Map<string, RecordedTest> | undefined;
function recorded(id: string): RecordedTest {
  byId ??= new Map((JSON.parse(readFileSync(new URL("../../public/labs/index.json", import.meta.url), "utf8")).tests as RecordedTest[]).map((t) => [t.id, t]));
  const test = byId.get(id);
  if (!test) throw new Error(`Labs has no recording of ${id}: change the page's <LabsRecordings>`);
  return test;
}

const TAG = /^<LabsRecordings tests="([^"]*)" \/>$/gm;

/** The ids that a page's `<LabsRecordings>` lines name */
export const recordedTests = (markdown: string): string[] => [...markdown.matchAll(TAG)].flatMap((m) => m[1].split(/\s+/).filter(Boolean));

function row(id: string): string {
  const { name, rules, level, seconds } = recorded(id);
  const link = `[${name.replace(/[[\]|\\]/g, "\\$&")}](/labs/replay?test=${id})`;
  const video = seconds ? `, ${Math.floor(seconds / 60)}:${String(Math.floor(seconds % 60)).padStart(2, "0")} video` : "";
  return `| ${link}${video} | ${rules ? `${rules}${level ? `, up to ${level}` : ""}` : "None"} |`;
}

/** The page's markdown with a table in place of each `<LabsRecordings>` line */
export function expandRecordings(markdown: string): string {
  return markdown.replace(TAG, (_, ids: string) =>
    ["| Atomic Red Team test | Rules matched |", "| --- | --- |", ...ids.split(/\s+/).filter(Boolean).map(row)].join("\n"),
  );
}
