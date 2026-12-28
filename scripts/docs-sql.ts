/**
 * Runs the SQL that a live block converts to over the block's own test events
 * and replays, in SQLite. The evaluator that grades the page never sees the
 * converted query, so this is the check that the query finds the same events,
 * and that a converted correlation counts, groups and orders as the rule says.
 */
import sqlite3InitModule from "@sqlite.org/sqlite-wasm";
import { parseTestEvents, wrongEvents } from "../src/lib/docsGrading";
import { countsRuleNames, parseReplay } from "../src/lib/docsReplay";
import type { LiveBlock } from "../src/lib/docsExamples";

type Row = Record<string, unknown>;

/** A list of objects has no one shape as columns, so its fields can't be graded here */
const hasRows = (value: unknown): boolean =>
  Array.isArray(value) ? value.some((v) => v && typeof v === "object") : !!value && typeof value === "object" && Object.values(value).some(hasRows);

/** Nested objects as dotted names, the way the pages' field names address them */
function flatten(event: Row, prefix = ""): Row {
  const out: Row = {};
  for (const [key, value] of Object.entries(event)) {
    if (value && typeof value === "object" && !Array.isArray(value)) Object.assign(out, flatten(value as Row, `${prefix}${key}.`));
    else out[prefix + key] = Array.isArray(value) ? JSON.stringify(value) : value;
  }
  return out;
}

const quote = (name: string) => `"${name.replaceAll('"', '""')}"`;

export async function openSql() {
  const sqlite3 = await sqlite3InitModule();

  /** The rows a query returns over the events. Text columns ignore case, as Sigma does. */
  function run(sql: string, events: Row[]): Row[] {
    const db = new sqlite3.oo1.DB(":memory:");
    try {
      db.createFunction("regexp", (_ctx: unknown, pattern: any, value: any) => {
        if (value === null || value === undefined) return null;
        // Python and SQLite extensions read inline flags that JavaScript does not
        const flags = /^\(\?([ims]+)\)/.exec(String(pattern));
        return new RegExp(String(pattern).slice(flags?.[0].length ?? 0), flags?.[1] ?? "").test(String(value)) ? 1 : 0;
      });
      const rows = events.map((e, i) => ({ _row: i, timestamp: e["@timestamp"], ...flatten(e) }) as Row);
      const seen = new Map<string, string>();
      for (const row of rows) for (const key of Object.keys(row)) if (!seen.has(key.toLowerCase())) seen.set(key.toLowerCase(), key);
      db.exec(`CREATE TABLE logs (${[...seen.values()].map((c) => `${quote(c)} COLLATE NOCASE`).join(", ")})`);
      for (const row of rows) {
        const keys = Object.keys(row).filter((k) => row[k] !== undefined);
        db.exec({
          sql: `INSERT INTO logs (${keys.map(quote).join(", ")}) VALUES (${keys.map(() => "?").join(", ")})`,
          bind: keys.map((k) => (typeof row[k] === "boolean" ? String(row[k]) : row[k])) as any,
        });
      }
      let name = "logs";
      const query = sql.replaceAll("<TABLE_NAME>", "logs");
      for (;;)
        try {
          return db.exec({ sql: query, rowMode: "object", returnValue: "resultRows" }) as Row[];
        } catch (e) {
          // A field that no event has is a column that is always null
          const message = (e as Error).message.trim();
          const column = /no such column: (.+)$/.exec(message)?.[1].replace(/^"|"$/g, "");
          const table = /no such table: (\w+)$/.exec(message)?.[1];
          if (column && !seen.has(column.toLowerCase())) {
            seen.set(column.toLowerCase(), column);
            db.exec(`ALTER TABLE ${quote(name)} ADD COLUMN ${quote(column)} COLLATE NOCASE`);
          } else if (table && name === "logs") {
            // A pipeline on the page names the table
            db.exec(`ALTER TABLE ${quote(name)} RENAME TO ${quote(table)}`);
            name = table;
          } else throw e;
        }
    } finally {
      db.close();
    }
  }

  /** What the converted queries get wrong, in words, or undefined when the block has nothing to grade. An exercise is wrong on purpose. */
  return function grade(block: LiveBlock, queries: string[]): string[] | undefined {
    if (block.exercise || block.tutorial) return undefined;
    const correlation = /^correlation:/m.test(block.rule);
    if (!correlation) {
      const tests = block.events ? parseTestEvents(block.events) : [];
      if (!tests.some((t) => t.expect !== undefined) || tests.some((t) => hasRows(t.event))) return undefined;
      const found = new Set(
        queries.flatMap((q) =>
          run(
            q,
            tests.map((t) => t.event),
          ).map((r) => r._row as number),
        ),
      );
      return wrongEvents(tests, found).map((w) => `${w.expected ? "misses" : "matches"} "${w.note ?? `event ${w.index + 1}`}"`);
    }
    const runs = parseReplay(block.replay);
    if (countsRuleNames(block.rule) || !runs.length || runs.some((r) => r.events.some(hasRows))) return undefined;
    return runs.flatMap((r) => {
      const alerted = queries.some((q) => run(q, r.events).length > 0);
      return alerted === r.alert ? [] : [`${alerted ? "alerts" : "stays quiet"} on "${r.note}"`];
    });
  };
}
