import { v4 as uuid } from "uuid";
import { dedentString, indentString, parseFirstYamlDocument } from "@/templates/template_utils.ts";
import type { FileItem } from "@/types/types.ts";
import * as yaml from "js-yaml";

export default function sigmaFilterTemplate(file: FileItem | undefined) {
  if (!file?.content) {
    return "";
  }

  // A rule that is mid-edit may not parse; fall back to an empty logsource
  // rather than throwing out of the "New file" menu.
  const rule = parseFirstYamlDocument(file.content);
  const logsource =
    rule.logsource && typeof rule.logsource === "object" ? rule.logsource : {};
  let logsourceYaml = yaml.dump(logsource).trim();
  // Filters reference rules by id or by name
  const rule_id = rule.id || rule.name || uuid();

  logsourceYaml = indentString(dedentString(logsourceYaml), 4);

  return (
    `title: Filter Out Domain Controllers
id: ${uuid()}
description: Filter out events from Domain Controllers
logsource:\n` +
    logsourceYaml +
    `
filter:
  rules:
    - ${rule_id}
  selection:
    ComputerName|startswith: "DC-"
  condition: not selection
`
  );
}
