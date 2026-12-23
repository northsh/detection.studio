/**
 * The YAML a correlation rule is replayed with in the Studio: its own file,
 * and the workspace's rules it names from other files.
 */
import { parseRules } from "@/lib/lab/rules";
import { correlateEvents, countsRuleNames, type CorrelationOutcome, type ReplayEvent } from "@/lib/docsReplay";

/** `files` holds the workspace's rule files, the correlation's own among them or not. */
export function correlationYaml(ruleYaml: string, files: string[]): { yaml: string } | { error: string } {
  let own: ReturnType<typeof parseRules>;
  try {
    own = parseRules(ruleYaml);
  } catch (e) {
    return { error: e instanceof Error ? e.message.split("\n")[0] : String(e) };
  }
  const named = (rule: { id?: string; name?: string }, ref: string) => rule.id === ref || rule.name === ref;
  // Rules in the correlation's own file are in its YAML already: a second copy would count each event twice
  const elsewhere = [...new Set(own.flatMap((r) => r.correlation?.rules ?? []))].filter((ref) => !own.some((r) => named(r, ref)));
  const others = files.flatMap((content) => {
    try {
      return parseRules(content);
    } catch {
      return [];
    }
  });
  const counted: typeof others = [];
  for (const ref of elsewhere) {
    const rule = others.find((r) => named(r, ref));
    if (!rule) return { error: `The correlation counts "${ref}", and no rule file in this workspace has that id or name.` };
    // A correlation can count another correlation, whose own rules then have to come along
    for (const needed of [rule, ...(rule.correlation?.rules ?? []).flatMap((name) => others.filter((r) => named(r, name)))])
      if (!counted.includes(needed)) counted.push(needed);
  }
  return { yaml: [...counted.map((r) => r.yaml), ruleYaml].join("\n---\n") };
}

/**
 * Runs the Studio's data through a correlation. Only a correlation that counts
 * matched rules' names needs the events parsed (docsReplay.ts), which NDJSON
 * and JSON arrays allow. Any other data goes to the engine as it is.
 */
export async function correlateData<R extends CorrelationOutcome>(yaml: string, data: string, correlate: (events: string) => Promise<R>): Promise<R> {
  if (!countsRuleNames(yaml)) return correlate(data);
  let events: ReplayEvent[];
  try {
    const text = data.trim();
    events = text.startsWith("[")
      ? JSON.parse(text)
      : text
          .split("\n")
          .filter((l) => l.trim())
          .map((l) => JSON.parse(l) as ReplayEvent);
  } catch {
    return correlate(data);
  }
  return correlateEvents(yaml, events, (rows) => correlate(JSON.stringify(rows)));
}
