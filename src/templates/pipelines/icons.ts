import type { Component } from "vue";
import {
  Activity,
  ArrowRightLeft,
  Ban,
  Braces,
  CaseLower,
  CalendarClock,
  Clock,
  ChartColumn,
  Columns3,
  Database,
  Filter,
  Group,
  HardDrive,
  KeyRound,
  ListTree,
  MonitorCog,
  ScrollText,
  ServerOff,
  Shapes,
  ShieldCheck,
  Table2,
  TableProperties,
  Waves,
  Workflow,
} from "lucide-vue-next";

/** Menu icon for each pipeline example, keyed by example id. */
export const PIPELINE_EXAMPLE_ICONS: Record<string, Component> = {
  // Generic
  "rename-fields": ArrowRightLeft,
  "prefix-fields": ListTree,
  "sysmon-logsource": MonitorCog,
  "exclude-hosts": ServerOff,
  "any-drive": HardDrive,
  "lowercase-values": CaseLower,
  placeholders: Braces,
  "unsupported-fields": Ban,
  // Splunk
  "splunk-index": Database,
  "splunk-cim": Shapes,
  "splunk-stats": ChartColumn,
  "splunk-eval-table": Table2,
  "splunk-lookup": ShieldCheck,
  "splunk-index-time": Clock,
  // Elastic
  "elastic-index": Database,
  "elastic-ecs": Shapes,
  "esql-stats": ChartColumn,
  "esql-keep": Columns3,
  "esql-relative-time": CalendarClock,
  "lucene-keyword": KeyRound,
  // Loki
  "loki-stream": Waves,
  "loki-metric": Activity,
  // SQL
  "sql-table": TableProperties,
  "sql-columns": Columns3,
  // Kusto
  "kusto-defender": Shapes,
  "kusto-custom-log": ScrollText,
  "kusto-summarize": ChartColumn,
  // Others
  "logscale-groupby": Group,
  "victorialogs-stream": Filter,
};

export const pipelineExampleIcon = (id: string): Component => PIPELINE_EXAMPLE_ICONS[id] ?? Workflow;
