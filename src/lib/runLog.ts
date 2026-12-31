/** Whole logs of Labs runs, from the store beside the films */
import { flattenRawLog } from "./rawLog";

/** Where a workspace's events come from, when they are too many to keep in the browser's storage */
export interface RunLog {
  url: string;
  /** The event a rule matched on the page, when it is from another recording of the test than the log */
  first?: string;
}

const sorted = (event: Record<string, unknown>) => JSON.stringify(Object.entries(event).sort(([a], [b]) => (a < b ? -1 : 1)));

/** The log as one flat event per line, after `first` if the log does not hold it */
export function withFirst(log: string, first?: string): string {
  if (!first) return log;
  const wanted = sorted(JSON.parse(first));
  return log.split("\n").some((line) => sorted(JSON.parse(line)) === wanted) ? log : `${first}\n${log}`;
}

export async function loadRunLog({ url, first }: RunLog): Promise<string> {
  const response = await fetch(url);
  if (!response.ok || !response.body) throw new Error("The log of this run did not load.");
  const text = await new Response(response.body.pipeThrough(new DecompressionStream("gzip"))).text();
  return withFirst(flattenRawLog(text), first);
}
