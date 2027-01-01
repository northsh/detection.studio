/**
 * The Studio's sample data as rows for its data pane: every event (the
 * evaluator returns only the matched ones), the columns worth showing first,
 * and how often each field occurs.
 */
export type SampleEvent = Record<string, unknown>;

export interface ParsedSample {
  events: SampleEvent[];
  /** More events exist than `events` holds. */
  truncated: boolean;
}

const isObject = (v: unknown): v is SampleEvent => !!v && typeof v === "object" && !Array.isArray(v);

/** One CSV record's cells: quoted cells may hold commas and doubled quotes. */
function csvCells(line: string): string[] {
  const cells: string[] = [];
  let cell = "";
  let quoted = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quoted) {
      if (c === '"' && line[i + 1] === '"') {
        cell += '"';
        i++;
      } else if (c === '"') quoted = false;
      else cell += c;
    } else if (c === '"') quoted = true;
    else if (c === ",") {
      cells.push(cell);
      cell = "";
    } else cell += c;
  }
  cells.push(cell);
  return cells;
}

/**
 * Events from a JSON array, a JSON object, NDJSON or CSV, up to `max` of
 * them. Null when a line does not parse: an index into a partial result
 * would differ from the evaluator's.
 */
export function parseSample(text: string, max = 100_000): ParsedSample | null {
  const trimmed = text.trim();
  if (!trimmed) return { events: [], truncated: false };
  if (trimmed[0] === "[") {
    try {
      const all = (JSON.parse(trimmed) as unknown[]).filter(isObject);
      return { events: all.slice(0, max), truncated: all.length > max };
    } catch {
      return null;
    }
  }
  const lines = trimmed.split(/\r?\n/).filter((l) => l.trim());
  if (trimmed[0] === "{") {
    const events: SampleEvent[] = [];
    try {
      for (const line of lines.slice(0, max)) {
        const event = JSON.parse(line) as unknown;
        if (!isObject(event)) return null;
        events.push(event);
      }
      return { events, truncated: lines.length > max };
    } catch {
      // One object printed over several lines
      try {
        const event = JSON.parse(trimmed) as unknown;
        return isObject(event) ? { events: [event], truncated: false } : null;
      } catch {
        return null;
      }
    }
  }
  // CSV with a header line. A quoted cell with a line break would need a real parser: give up on it.
  if (!lines[0].includes(",") || lines.some((l) => (l.match(/"/g)?.length ?? 0) % 2)) return null;
  const header = csvCells(lines[0]);
  const events = lines.slice(1, max + 1).map((line) => {
    const cells = csvCells(line);
    return Object.fromEntries(header.map((name, i) => [name, cells[i] ?? ""]));
  });
  return { events, truncated: lines.length - 1 > max };
}

export interface FieldStat {
  field: string;
  /** Events that carry the field with a value. */
  count: number;
  /** Different values seen, counted up to 50. */
  distinct: number;
  /** The first value seen, as text. */
  example: string;
}

export const cellText = (value: unknown): string =>
  value === undefined || value === null ? "" : typeof value === "object" ? JSON.stringify(value) : String(value);

/** Every field of the events, most common first. */
export function fieldStats(events: SampleEvent[]): FieldStat[] {
  const stats = new Map<string, { count: number; values: Set<string>; example: string }>();
  for (const event of events)
    for (const [field, value] of Object.entries(event)) {
      if (value === undefined || value === null || value === "") continue;
      const text = cellText(value);
      const stat = stats.get(field) ?? { count: 0, values: new Set<string>(), example: text };
      stat.count++;
      if (stat.values.size < 50) stat.values.add(text);
      stats.set(field, stat);
    }
  return [...stats].map(([field, s]) => ({ field, count: s.count, distinct: s.values.size, example: s.example })).sort((a, b) => b.count - a.count);
}

const TIME_FIELD = /^(@timestamp|_time|timestamp|time|utctime|eventtime|timecreated|timegenerated|date)$/i;

/**
 * The columns a table of these events opens with: a timestamp, the fields the
 * rule reads, then the most common ones. A field with one value across every
 * event tells rows apart poorly, so it goes last.
 */
export function pickColumns(stats: FieldStat[], ruleFields: string[], max = 8): string[] {
  const present = new Set(stats.map((s) => s.field));
  const time = stats.filter((s) => TIME_FIELD.test(s.field)).map((s) => s.field);
  const rule = ruleFields.filter((f) => present.has(f));
  const varied = stats.filter((s) => s.distinct > 1).map((s) => s.field);
  const constant = stats.filter((s) => s.distinct <= 1).map((s) => s.field);
  return [...new Set([...time.slice(0, 1), ...rule, ...varied, ...constant])].slice(0, max);
}
