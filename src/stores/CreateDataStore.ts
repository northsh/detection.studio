import { defineStore, type StoreDefinition } from "pinia";
import { type Ref, ref } from "vue";
import type { Expectation } from "@/lib/docsExamples";

/**
 * Metadata about SigmaHQ validation / regression test data that was
 * auto-loaded from a rule's `regression_tests_path`.
 */
export interface ValidationMetadata {
  /** The rule ID this validation data belongs to */
  ruleId: string;
  /** Human-readable rule title */
  ruleTitle: string;
  /** Name of the regression test (e.g. "Positive Detection Test") */
  testName: string;
  /** Expected number of matches */
  expectedMatchCount: number;
  /** Provider that generated the test data (e.g. "Microsoft-Windows-Sysmon") */
  provider: string;
  /** Original regression_tests_path from the Sigma rule YAML */
  regressionTestsPath: string;
}

export interface DataStoreInterface {
  current_data_frame: Ref<string | null>;
  /** Metadata when data was auto-loaded from SigmaHQ validation JSON */
  validation_metadata: Ref<ValidationMetadata | null>;
  /** What a docs page expects of each event (one per NDJSON line), when the data came from a docs example */
  expectations: Ref<Expectation[] | null>;

  setCurrentDataFrame(data_frame: string): void;

  /** Load a docs example's events with what the page expects of each */
  setExampleData(data_frame: string, expectations: Expectation[] | null): void;

  clearCurrentDataFrame(): void;

  /** Load validation data with associated metadata */
  setValidationData(data_frame: string, metadata: ValidationMetadata): void;
}

export function createDataStore(id: string): StoreDefinition<string, DataStoreInterface> {
  // @ts-expect-error
  return defineStore(
    id + "-data",
    (): DataStoreInterface => {
      // State
      const current_data_frame: Ref<string | null> = ref(null);
      const validation_metadata: Ref<ValidationMetadata | null> = ref(null);
      const expectations: Ref<Expectation[] | null> = ref(null);

      // Actions
      function setCurrentDataFrame(data_frame: string) {
        current_data_frame.value = data_frame;
        // Clear validation metadata and expectations when data is set manually
        validation_metadata.value = null;
        expectations.value = null;
      }

      function setExampleData(data_frame: string, expected: Expectation[] | null) {
        current_data_frame.value = data_frame;
        validation_metadata.value = null;
        expectations.value = expected;
      }

      function clearCurrentDataFrame() {
        current_data_frame.value = null;
        validation_metadata.value = null;
        expectations.value = null;
      }

      function setValidationData(data_frame: string, metadata: ValidationMetadata) {
        current_data_frame.value = data_frame;
        validation_metadata.value = metadata;
        expectations.value = null;
      }

      return {
        current_data_frame,
        validation_metadata,
        expectations,
        setCurrentDataFrame,
        setExampleData,
        clearCurrentDataFrame,
        setValidationData,
      };
    },
    {
      persist: true,
    },
  );
}
