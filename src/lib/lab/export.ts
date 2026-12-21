/**
 * A lab run as files for a rule repository: the rules, each test's definition
 * and the events every step recorded, split by log source so sigma-cli's
 * `sigma match` can replay them, plus a script that does.
 */
import * as yaml from "js-yaml";
import type { ExampleSeed } from "@/lib/docsExamples";
import { eventsFor, type LabEvent } from "./ingest";
import { parseRules, type LabRule } from "./rules";
import type { ScenarioResult } from "./scenario";

export interface ExportFile {
  path: string;
  content: string;
}

type Logsource = LabRule["logsource"];

/** A log source as a file suffix and as `sigma match` arguments. */
function route(logsource: Logsource): { key: string; args: string } {
  if (logsource.category) return { key: logsource.category, args: `--category ${logsource.category}` };
  if (logsource.service) return { key: logsource.service, args: `--service ${logsource.service}` };
  return { key: "syslog", args: "" };
}

const slug = (text: string) =>
  text
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "") || "rule";

/** Each event with the guest's time on it: correlation rules count inside a time window. */
const ndjson = (events: LabEvent[]) => events.map((e) => JSON.stringify({ "@timestamp": e.time, ...e.data })).join("\n") + "\n";

/** The rules a result was graded with that belong in an export: the test's own, and pack rules that fired. */
export function exportedRules(result: ScenarioResult): LabRule[] {
  const own = parseRules(result.scenario.rule);
  const fired = new Map<string, LabRule>();
  for (const step of result.steps) for (const d of step.detections) if (d.rule.origin !== "test") fired.set(d.rule.title, d.rule);
  return [...own, ...fired.values()];
}

/**
 * The files of an export, for the tests that have run. With `sharedRules` the
 * rules and test definitions are already in the archive (a Studio workspace,
 * rules in `rules/`), so only the events and check.sh are written.
 */
export function labExport(results: ScenarioResult[], options: { sharedRules?: boolean } = {}): ExportFile[] {
  const files: ExportFile[] = [];
  const checks: string[] = [];
  for (const result of results) {
    const { scenario } = result;
    if (result.error || !result.steps.length) continue;
    const rules = exportedRules(result);
    const { id, title, attack, summary, setup, steps, gap } = scenario;
    const rulesDir = options.sharedRules ? "rules" : `rules/${id}`;
    if (!options.sharedRules) {
      const names = new Set<string>();
      for (const rule of rules) {
        let name = slug(rule.title);
        for (let n = 2; names.has(name); n++) name = `${slug(rule.title)}_${n}`;
        names.add(name);
        files.push({ path: `${rulesDir}/${name}.yml`, content: `${rule.yaml}\n` });
      }
      files.push({
        path: `tests/${id}/test.yml`,
        content: yaml.dump(
          { id, title, ...(attack ? { attack } : {}), summary, ...(setup?.length ? { setup } : {}), steps, ...(gap ? { gap } : {}) },
          { lineWidth: -1 },
        ),
      });
    }

    // sigma match also prints the matches of a rule a correlation counts: those lines are left out of the count
    const counted = new Set(rules.filter((r) => r.correlation && !r.correlation.generate).flatMap((r) => r.correlation!.rules));
    const skip = rules
      .filter((r) => !r.correlation && ((r.id && counted.has(r.id)) || (r.name && counted.has(r.name))))
      .map((r) => (r.id ? `"id": "${r.id}"` : `"name": "${r.name}"`));
    const prefix = skip.length ? `skip='${skip.join("\n")}' ` : "";
    const routes = new Map<string, { logsource: Logsource; args: string; titles: Set<string> }>();
    for (const rule of rules) {
      // A correlation rule has no log source of its own: it is checked on the events of the rules it counts
      const sources = rule.correlation
        ? rules.filter((r) => !r.correlation && rule.correlation!.rules.some((ref) => r.id === ref || r.name === ref)).map((r) => r.logsource)
        : [rule.logsource];
      for (const logsource of sources) {
        const { key, args } = route(logsource);
        const entry = routes.get(key) ?? { logsource, args, titles: new Set<string>() };
        entry.titles.add(rule.title);
        routes.set(key, entry);
      }
    }
    for (const [index, step] of result.steps.entries()) {
      for (const [key, { logsource, args, titles }] of routes) {
        const events = eventsFor(logsource, step.window);
        if (!events.length) continue;
        const path = `tests/${id}/step-${index + 1}.${key}.ndjson`;
        files.push({ path, content: ndjson(events) });
        const fired = step.detections.some((d) => titles.has(d.rule.title));
        const note =
          step.step.expect && (step.step.expect === "fire") !== step.fired
            ? `  # the test expects this step to ${step.step.expect === "fire" ? "fire" : "stay silent"}`
            : "";
        checks.push(`${prefix}check ${fired ? "fire  " : "silent"} ${path} ${rulesDir} ${args}`.trimEnd() + note);
      }
    }
  }
  if (!files.length) return [];
  files.push({ path: "check.sh", content: checkScript(checks, options.sharedRules ? "*.yaml" : "*.yml") });
  if (!options.sharedRules) files.push({ path: "README.md", content: README });
  return files;
}

function checkScript(checks: string[], pattern: string): string {
  return `#!/bin/sh
# Replays the events each test step recorded against the exported rules with
# sigma-cli, and compares each result with what the lab saw.
#   pip install sigma-cli && sh check.sh
fail=0
check() {
  want=$1; events=$2; rules=$3; shift 3
  n=$(sigma match -q -F jsonl -P '${pattern}' --product linux "$@" -e "$events" "$rules" | grep -vF "\${skip:-no rule is skipped}" | wc -l)
  if { [ "$want" = fire ] && [ "$n" -gt 0 ]; } || { [ "$want" = silent ] && [ "$n" -eq 0 ]; }; then
    echo "ok   $events: $want ($n matches)"
  else
    echo "FAIL $events: want $want, got $n matches"; fail=1
  fi
}

${checks.join("\n")}

exit $fail
`;
}

const README = `# Detection Studio lab export

Rules and the events recorded while each test ran in the lab's Linux guest.

- \`rules/<test>/\`: the Sigma rules each test was graded with.
- \`tests/<test>/test.yml\`: the commands of each step and what each should do.
- \`tests/<test>/step-<n>.<log source>.ndjson\`: the events step n logged, one file per log source the rules read.
- \`check.sh\`: runs \`sigma match\` on every events file and compares the result with the lab's.

\`\`\`bash
pip install sigma-cli
sh check.sh
\`\`\`

One file by hand:

\`\`\`bash
sigma match --product linux --category process_creation \\
    -e tests/<test>/step-1.process_creation.ndjson rules/<test>
\`\`\`

The events come from auditd and syslog on 32-bit Alpine Linux. \`process_creation\` events are built from audit \`EXECVE\` records.
`;

/** A test and the events it recorded as a Studio workspace: its rules as files, and the events its first rule reads as sample data. */
export function studioSeed(result: ScenarioResult): ExampleSeed | null {
  const rules = exportedRules(result);
  if (!rules.length) return null;
  const names = new Set<string>();
  const files = rules.map((rule) => {
    let name = slug(rule.title);
    for (let n = 2; names.has(name); n++) name = `${slug(rule.title)}_${n}`;
    names.add(name);
    return { name, content: `${rule.yaml}\n`, type: "sigma" as const };
  });
  const events = result.steps.flatMap((step) => eventsFor(rules[0].logsource, step.window));
  return {
    name: `Lab: ${result.scenario.title}`,
    siem: "splunk",
    pipelines: [],
    files,
    events: events.length ? ndjson(events).trimEnd() : null,
    origin: `lab/${result.scenario.id}`,
  };
}
