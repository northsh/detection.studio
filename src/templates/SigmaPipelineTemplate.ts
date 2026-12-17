import type { FileItem } from "@/types/types";
import { parseFirstYamlDocument } from "@/templates/template_utils.ts";
import * as yaml from "js-yaml";

import { v4 as uuid } from "uuid";
import { useWorkspaceStore } from "@/stores/WorkspaceStore.ts";

class SigmaPipeline {
  name: string = "Example Sigma Pipeline Config";
  priority: number = 100;
  transformations: any[] = [];

  addTransformation(id: string, type: string, fields: object, logsource: object) {
    delete (logsource as any)["definition"];

    this.transformations.push({
      id: id || uuid(),
      type: type,
      ...fields,
      rule_conditions: [
        {
          type: "logsource",
          ...logsource,
        },
      ],
    });
  }

  addCondition(id: string, index: string, source: string, logsource: object) {
    delete (logsource as any)["definition"];

    this.transformations.push({
      id: id || uuid(),
      type: "add_condition",
      conditions: {
        index: index,
        source: source,
      },
      rule_conditions: [
        {
          type: "logsource",
          ...logsource,
        },
      ],
    });
  }

  fieldMapping(id: string, mapping: object, logsource: object) {
    delete (logsource as any)["definition"];

    this.transformations.push({
      id: id || uuid(),
      type: "field_name_mapping",
      mapping: mapping,
      rule_conditions: [
        {
          type: "logsource",
          ...logsource,
        },
      ],
    });
  }
}

export default function sigmaPipelineTemplate(file: FileItem, kind?: string) {
  if (!file?.content) {
    return "";
  }

  if (!kind) {
    kind = useWorkspaceStore().currentWorkspace?.sigmaStore()?.selected_siem || "splunk";
  }

  /**
   * Parse Sigma Rule
   */
  const rule = parseFirstYamlDocument(file.content);
  const logsource: Record<string, any> =
    rule.logsource && typeof rule.logsource === "object" ? rule.logsource : {};

  const pipeline = new SigmaPipeline();

  if (logsource) {
    /**
     * Adding Conditions for Splunk SPL queries
     */
    if (kind === "splunk") {
      pipeline.addCondition("prefix_source_and_index", "index_name", "Source/Type", logsource);
    }

    /**
     * Adding Conditions for Splunk SPL queries
     */
    if (kind === "esql") {
      pipeline.addTransformation(
        "prefix_esql_logs",
        "set_state",
        {
          key: "index",
          val: "logs-test-*",
        },
        logsource,
      );
    }

    /**
     * Adding Conditions for Splunk SPL queries
     */
    if (kind === "loki") {
      pipeline.addTransformation(
        "loki_custom_mapping",
        "set_custom_log_source",
        {
          selection: {
            job: "job-name",
            app: "loki",
          },
        },
        logsource,
      );
    }

    /**
     * Add Condition Transformation
     */
    pipeline.fieldMapping(
      "map_fields",
      {
        // TODO Map to Sigma Fields that exist
        status: "status",
      },
      logsource,
    );
  }

  // js-yaml >= 5 refuses to serialise class instances ("unacceptable kind of an
  // object to dump"), so hand it a plain object.
  return yaml.dump({
    name: pipeline.name,
    priority: pipeline.priority,
    transformations: pipeline.transformations,
  });
}
