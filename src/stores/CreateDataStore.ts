import { defineStore, type StoreDefinition } from "pinia";
import { type Ref, ref } from "vue";
import type { Expectation } from "@/lib/docsExamples";
import { loadRunLog, type RunLog } from "@/lib/runLog";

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

  /** The Labs log that the events are from, until the reader changes them */
  log: Ref<RunLog | null>;

  setCurrentDataFrame(data_frame: string): void;

  /** Load the whole log of a Labs run. Only its address is kept in the browser */
  setLog(data_frame: string, log: RunLog): void;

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
      const log: Ref<RunLog | null> = ref(null);

      // Actions
      function setCurrentDataFrame(data_frame: string) {
        current_data_frame.value = data_frame;
        log.value = null;
        // Clear validation metadata and expectations when data is set manually
        validation_metadata.value = null;
        expectations.value = null;
      }

      function setExampleData(data_frame: string, expected: Expectation[] | null) {
        current_data_frame.value = data_frame;
        validation_metadata.value = null;
        expectations.value = expected;
        log.value = null;
      }

      function setLog(data_frame: string, from: RunLog) {
        setCurrentDataFrame(data_frame);
        log.value = from;
      }

      function clearCurrentDataFrame() {
        current_data_frame.value = null;
        log.value = null;
        validation_metadata.value = null;
        expectations.value = null;
      }

      function setValidationData(data_frame: string, metadata: ValidationMetadata) {
        current_data_frame.value = data_frame;
        validation_metadata.value = metadata;
        expectations.value = null;
        log.value = null;
      }

      return {
        current_data_frame,
        validation_metadata,
        expectations,
        log,
        setLog,
        setCurrentDataFrame,
        setExampleData,
        clearCurrentDataFrame,
        setValidationData,
      };
    },
    {
      persist: {
        serializer: {
          // A whole log is larger than the browser's storage allows
          serialize: (state) => JSON.stringify(state.log ? { ...state, current_data_frame: null } : state),
          deserialize: JSON.parse,
        },
        afterHydrate: async ({ store }) => {
          const from: RunLog | null = store.log;
          if (!from || store.current_data_frame) return;
          const events = await loadRunLog(from).catch(() => null);
          // The reader can have loaded something else meanwhile
          if (events && store.log?.url === from.url && !store.current_data_frame) store.setLog(events, from);
        },
      },
    },
  );
}
