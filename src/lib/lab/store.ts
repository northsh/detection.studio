/**
 * The lab's log store: an in-memory SQLite database (the official WASM build)
 * holding every event the guest sent, with one view per Sigma log source.
 */
import type { Database, Sqlite3Static } from "@sqlite.org/sqlite-wasm";
import type { LabEvent } from "./ingest";

export const SCHEMA = `
CREATE TABLE events (
  id INTEGER PRIMARY KEY,
  time TEXT NOT NULL,
  source TEXT NOT NULL,
  app TEXT NOT NULL,
  raw TEXT NOT NULL,
  data TEXT NOT NULL,
  -- Set once a test has run: the test's id and the step (from 1) the event belongs to
  test TEXT,
  step INTEGER
);
CREATE INDEX events_source ON events (source);
CREATE VIEW syslog AS
  SELECT id, time, test, step, app AS program, data ->> 'facility' AS facility, data ->> 'severity' AS severity, data ->> 'message' AS message
  FROM events WHERE source = 'syslog';
CREATE VIEW auditd AS
  SELECT id, time, test, step, data ->> 'type' AS type, data ->> 'key' AS key, data ->> 'exe' AS exe, data ->> 'name' AS name, raw
  FROM events WHERE source = 'auditd';
CREATE VIEW process_creation AS
  SELECT id, time, test, step, data ->> 'User' AS User, data ->> 'Image' AS Image, data ->> 'CommandLine' AS CommandLine,
    data ->> 'ParentImage' AS ParentImage, data ->> 'ParentCommandLine' AS ParentCommandLine
  FROM events WHERE source = 'process_creation';
`;

export interface QueryResult {
  columns: string[];
  rows: unknown[][];
}

export class LogStore {
  private constructor(
    private sqlite3: Sqlite3Static,
    private db: Database,
  ) {}

  static open(sqlite3: Sqlite3Static): LogStore {
    const db = new sqlite3.oo1.DB(":memory:");
    db.exec(SCHEMA);
    return new LogStore(sqlite3, db);
  }

  insert(events: LabEvent[]) {
    if (!events.length) return;
    const stmt = this.db.prepare("INSERT INTO events (id, time, source, app, raw, data) VALUES (?, ?, ?, ?, ?, ?)");
    try {
      this.db.exec("BEGIN");
      for (const e of events) stmt.bind([e.id, e.time, e.source, e.app, e.raw, JSON.stringify(e.data)]).stepReset();
      this.db.exec("COMMIT");
    } finally {
      stmt.finalize();
    }
  }

  /** Run a read query. Throws SQLite's message on an error. */
  query(sql: string, limit = 200): QueryResult {
    const columns: string[] = [];
    const rows: unknown[][] = [];
    const stmt = this.db.prepare(sql);
    try {
      if (!this.sqlite3.capi.sqlite3_stmt_readonly(stmt)) throw new Error("The log store takes SELECT statements");
      columns.push(...stmt.getColumnNames());
      while (rows.length < limit && stmt.step()) rows.push(stmt.get([]) as unknown[]);
    } finally {
      stmt.finalize();
    }
    return { columns, rows };
  }

  /** Record which test and step the events with ids from `first` to `last` belong to. */
  tag(test: string, step: number, first: number, last: number) {
    this.db.exec({ sql: "UPDATE events SET test = ?, step = ? WHERE id BETWEEN ? AND ?", bind: [test, step, first, last] });
  }

  count(): number {
    return Number(this.db.selectValue("SELECT count(*) FROM events"));
  }

  clear() {
    this.db.exec("DELETE FROM events");
  }

  close() {
    this.db.close();
  }
}
