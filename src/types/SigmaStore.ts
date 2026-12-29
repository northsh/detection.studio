import { type Ref, type WritableComputedRef } from "vue";
import type { BackendDescription, FieldMapping } from "@northsh/pysigma-node";
import type { Exclusion } from "@/lib/fieldFilter";
import type { RsigmaEvalResult } from "@/lib/rsigma-wasm/rsigmaEvaluator";
import type { FileItem } from "@/types/types";

export interface SearchResult {
  matches: any[];
  stats: {
    totalMatches: number;
    totalRecords: number;
  };
  error?: string;
}

/** Everything a conversion of the active rule depends on */
export interface ConversionInput {
  rule: string;
  target: string;
  pipelines: string[];
  pipelineYamls: string[];
  filterYaml: string;
  format: string;
  options: Record<string, unknown>;
}

export interface SigmaStore {
  /** Begin converting and evaluating this workspace. The Studio calls it for the workspace it shows. */
  start: () => void;
  convert: (
    rule: string,
    target: string,
    pipeline: string[],
    pipelineYmls: string[],
    filterYml: string,
    format?: string,
    backendOptions?: Record<string, unknown>,
  ) => Promise<string | undefined>;
  /** Pipeline files in the workspace that apply to the selected SIEM. */
  pipeline_files: Ref<FileItem[]>;
  convertWithCurrentSettings: (rule: string) => Promise<{ query?: string; error?: string }>;
  /** Fields of the converted rule and their names in the output. */
  siem_fields: Ref<FieldMapping[]>;
  addExclusion: (exclusion: Exclusion | Exclusion[]) => { success: boolean; fileName?: string; fileId?: string; error?: string };
  removeField: (fields: string[]) => { success: boolean; fileName?: string; fileId?: string; error?: string };
  renameField: (field: string, output: string) => { kind: "existing" | "update" | "create"; fileId: string; fileName: string; key: string; scope: string };
  ejectPipeline: (name: string) => Promise<{ success: boolean; fileId?: string; skipped?: string[]; error?: string }>;
  getAvailablePipelines: (target: string) => Promise<{ success: boolean; pipelines: string[]; error?: string }>;
  /** Targets shown beside the selected one */
  compare_targets: Ref<string[]>;
  /** The built-in pipeline each of those targets uses */
  compare_pipelines: Ref<Record<string, string>>;
  conversionFor: (target: string) => ConversionInput;
  siem_query: Ref<string>;
  siem_conversion_error: Ref<string>;
  selected_siem: Ref<string>;
  selected_pipelines: Ref<string[]>;
  /** Output format per SIEM id. */
  output_formats: Ref<Record<string, string>>;
  /** Backend options per SIEM id. */
  backend_options: Ref<Record<string, Record<string, unknown>>>;
  /** Output format of the selected SIEM ("default" unless chosen). */
  selected_format: WritableComputedRef<string>;
  /** Backend options of the selected SIEM. */
  selected_backend_options: WritableComputedRef<Record<string, unknown>>;
  /** Formats and options the selected SIEM's backend offers, once known. */
  backend_description: Ref<BackendDescription | null>;
  backend_description_error: Ref<string>;
  active_sigma_rule_file_id: Ref<string>;
  followOpenRule: () => void;
  updateSelectedPipelines: (pipelines: string[]) => void;
  isReady: Readonly<Ref<boolean>>;

  // rsigma evaluation state
  search_results: Ref<RsigmaEvalResult | null>;
  is_searching: Ref<boolean>;
  search_error: Ref<string>;
  unsupported_pipelines: Ref<{ name: string; error: string }[]>;
  is_data_loaded: Ref<boolean>;
  data_loading_error: Ref<string>;

  // SigmaHQ validation data state
  validation_loading: Ref<boolean>;
  validation_error: Ref<string>;
  /** Loads the rule's own SigmaHQ test events again after they were cleared */
  loadValidationData: () => Promise<void>;
  /** A detection rule on some events, with the workspace's pipelines and filters. Null once `isStale` */
  evaluateRule: (
    ruleYaml: string,
    eventsJson: string,
    isStale?: () => boolean,
  ) => Promise<{ result: RsigmaEvalResult; skipped: { name: string; error: string }[] } | null>;
}
