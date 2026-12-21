/**
 * Loki stores one stream per distinct combination of label values. Promoting
 * a field to a label multiplies the stream count by its number of values, and
 * the tenant's lines are shared out across those streams.
 */

export interface LabelField {
  name: string;
  /** Distinct values in a day */
  values: number;
  /** Where the Loki page puts it */
  home: "label" | "metadata" | "line";
}

export const FIELDS: LabelField[] = [
  { name: "service_name", values: 12, home: "label" },
  { name: "host", values: 40, home: "label" },
  { name: "env", values: 3, home: "label" },
  { name: "level", values: 5, home: "line" },
  { name: "user", values: 800, home: "line" },
  { name: "pid", values: 30_000, home: "metadata" },
  { name: "src_ip", values: 20_000, home: "line" },
];

/** Loki's default `max_global_streams_per_user` */
export const STREAM_LIMIT = 5000;
/** A tenant writing two million lines an hour */
export const LINES_PER_HOUR = 2_000_000;

/** Streams in a day: the product of the label cardinalities, never more than one stream per line */
export function streams(labels: string[]): number {
  const product = FIELDS.filter((f) => labels.includes(f.name)).reduce((p, f) => p * f.values, 1);
  return Math.min(product, LINES_PER_HOUR * 24);
}

export const linesPerStreamHour = (labels: string[]) => LINES_PER_HOUR / streams(labels);
