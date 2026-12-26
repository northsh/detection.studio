/** Problems as files for other tools: plain JSON, and SARIF 2.1.0 for code scanning and editors */
import type { Problem } from "./check";

const TOOL = { name: "detection.studio", url: "https://detection.studio" };

/** One line for each kind of problem. SARIF viewers show it as the rule's description. */
export const CODES: Record<string, string> = {
  yaml: "The file is not valid YAML, or not a mapping",
  "missing-field": "A required field is missing",
  "missing-id": "The rule has no id",
  "invalid-id": "The id is not a UUID",
  "invalid-name": "The name is not text",
  "invalid-date": "A date is not written as yyyy-mm-dd",
  "invalid-level": "The level is not one of Sigma's",
  "invalid-status": "The status is not one of Sigma's",
  "invalid-tag": "A tag has no namespace",
  "duplicate-tag": "A tag is listed twice",
  "duplicate-id": "Two rules share an id",
  "duplicate-name": "Two rules share a name",
  logsource: "The log source is empty or not a mapping",
  detection: "The detection is not a mapping",
  condition: "The condition does not parse, or names a selection that does not exist",
  "empty-selection": "A selection is empty",
  "unused-selection": "The condition does not use a selection",
  "unknown-modifier": "pySigma does not have the modifier",
  modifiers: "The modifiers do not work together",
  value: "A value has a type or form that its modifier does not take",
  correlation: "The correlation is incomplete or has an invalid setting",
  filter: "The filter is incomplete",
  "filter-target": "The filter does not apply to a rule it names",
  "missing-rule": "A correlation or filter names a rule that is not in these files",
  action: "The collection action is unknown",
  pipeline: "The pipeline has an unknown key or an invalid setting",
  "lab-file": "The lab test or VM file is incomplete",
};

const count = (problems: Problem[], severity: Problem["severity"]) => problems.filter((p) => p.severity === severity).length;

export function problemsJson(problems: Problem[], files: number): string {
  const report = {
    tool: TOOL.name,
    files,
    errors: count(problems, "error"),
    warnings: count(problems, "warning"),
    problems: problems.map(({ path, line, severity, code, message }) => ({ path, line, severity, code, message })),
  };
  return `${JSON.stringify(report, null, 2)}\n`;
}

export function problemsSarif(problems: Problem[]): string {
  const ids = [...new Set(problems.map((p) => p.code))].sort();
  const log = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: TOOL.name,
            informationUri: TOOL.url,
            rules: ids.map((id) => ({ id, shortDescription: { text: CODES[id] ?? id } })),
          },
        },
        results: problems.map((p) => ({
          ruleId: p.code,
          ruleIndex: ids.indexOf(p.code),
          level: p.severity,
          message: { text: p.message },
          locations: [
            {
              physicalLocation: {
                // A URI relative to the folder, so spaces and # in file names are escaped
                artifactLocation: { uri: p.path.split("/").map(encodeURIComponent).join("/") },
                region: { startLine: p.line },
              },
            },
          ],
        })),
      },
    ],
  };
  return `${JSON.stringify(log, null, 2)}\n`;
}
