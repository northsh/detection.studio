/** The logs that a user's events come from, as "product/category" or "product/service", for a filter on the rule browser */
import { logOf, reads, type LogSource } from "./logSource";

type Event = Record<string, unknown>;

/** Events in another shape, such as CloudTrail's or ECS, belong to no log here */
function known(event: Event): boolean {
  if (typeof event.Channel === "string") return true;
  if (typeof event.type === "string") return /^[A-Z][A-Z_]+$/.test(event.type);
  return typeof event.Image === "string" && event.Image.startsWith("/");
}

export function logsIn(events: Event[]): string[] {
  const seen = new Set<string>();
  for (const event of events) {
    if (!known(event)) continue;
    const log = logOf(event);
    for (const name of [...log.categories, ...log.services]) seen.add(`${log.product}/${name}`);
  }
  return [...seen].sort();
}

/** Whether a rule for `source` reads one of these logs. A rule for a whole product, such as any Windows log, counts as none */
export function readsOneOf(source: LogSource, logs: string[]): boolean {
  if (!source.category && !source.service) return false;
  return logs.some((key) => {
    const [product, name] = key.split("/");
    return reads(source, { product, categories: [name], services: [name] });
  });
}
