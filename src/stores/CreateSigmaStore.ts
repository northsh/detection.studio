import { defineStore, type StoreDefinition } from "pinia";
import { computed, onScopeDispose, ref, watch } from "vue";
import { computedAsync, useOnline } from "@vueuse/core";

import type { FileItem } from "@/types/types.ts";
import type { ConversionInput, SigmaStore } from "@/types/SigmaStore";
import type { RsigmaEvalResult } from "@/lib/rsigma-wasm/rsigmaEvaluator";
import type { ValidationMetadata } from "@/stores/CreateDataStore";
import { useSettingsStore } from "@/stores/SettingsStore";
import type { BackendDescription, FieldMapping } from "@northsh/pysigma-node";
import { planRename, suggestName, parseRule } from "@/lib/renamePipeline";
import { dropFieldPipeline, exclusionFilter, ruleInfo, withRuleId, type Exclusion } from "@/lib/fieldFilter";
import { pipelineAppliesTo } from "@/lib/pipelineScope";
import { DEFAULT_OUTPUT_FORMATS } from "@/types/SIEMs";
import { converterReady, evaluatorReady, getConverter, getEvaluator } from "@/lib/sigmaEngine";
import { offlineProblem } from "@/lib/offline";
import { correlateData, correlationYaml } from "@/lib/correlationRules";
import { createFileStore } from "@/stores/CreateFileStore";
import { createDataStore } from "@/stores/CreateDataStore";

export function createSigmaStore(id: string): StoreDefinition<string, SigmaStore> {
  // @ts-expect-error
  return defineStore(
    id + "-sigma",
    (): SigmaStore => {
      // This workspace's own file and data stores (same ids as the ones on
      // its Workspace entry), not whichever workspace happens to be current:
      // a store created while another workspace is current (an imported
      // link, a restored workspace) must still act on its own files.
      const ownFileStore = createFileStore(id)();
      const ownDataStore = createDataStore(id)();
      const fs = computed(() => ownFileStore);

      // Manage active Sigma rule file
      const active_sigma_rule_file_id = ref("");
      const file_content = computed(() => fs.value?.getFile(active_sigma_rule_file_id.value)?.content);

      /** The query follows the open file, unless that is a filter, a pipeline or a test */
      function followOpenRule() {
        const file = fs.value.getActiveFile();
        if (file && ["sigma", "correlation"].includes(file.type)) active_sigma_rule_file_id.value = file.id;
      }
      watch(() => fs.value.getActiveFile(), followOpenRule, { immediate: true });

      // SIEM conversion settings — default to user's preferred SIEM from settings
      const settingsStore = useSettingsStore();
      const selected_siem = ref(settingsStore.defaultSIEM || "splunk");
      const siem_conversion_error = ref("");

      // Nothing converts or evaluates until the Studio shows this workspace:
      // the workspace menu and pages like Settings create the store only to
      // read its settings.
      const started = ref(false);
      function start() {
        if (started.value) return;
        started.value = true;
        // The selected SIEM's backend is installed while the engine boots
        getConverter(selected_siem.value);
        getEvaluator();
      }
      const isReady = computed(() => converterReady.value);

      // ── rsigma evaluation engine ──────────────────────────────────
      const search_results = ref<RsigmaEvalResult | null>(null);
      const is_searching = ref(false);
      const search_error = ref("");
      const is_data_loaded = computed(() => !!ownDataStore.current_data_frame);
      const data_loading_error = ref("");

      // Get reactive reference to the data store's current_data_frame
      const current_data = computed(() => ownDataStore.current_data_frame ?? null);

      // Pipeline files that apply to the selected SIEM (see pipelineAppliesTo),
      // used for both rsigma evaluation and conversion.
      const pipelineFilesFor = (siem: string): FileItem[] =>
        fs.value?.files.filter((f: FileItem) => f.type === "pipeline" && !f.off && !!f.content?.trim() && pipelineAppliesTo(f.content, siem)) || [];
      const pipeline_files = computed<FileItem[]>(() => pipelineFilesFor(selected_siem.value));
      const pipeline_yamls = computed(() => pipeline_files.value.map((f) => f.content));

      // Pipelines rsigma could not use, skipped for sample-data evaluation only
      // (conversion still applies them).
      const unsupported_pipelines = ref<{ name: string; error: string }[]>([]);

      // Collect filter YAML content from the file store for rsigma evaluation
      const filter_yamls = computed(() => {
        return (
          fs.value?.files
            .filter((f: FileItem) => f.type === "filter" && !f.off)
            .map((f: FileItem) => f.content)
            .filter((c: string) => c && c.trim().length > 0) || []
        );
      });

      // A correlation rule is evaluated with the rule files it counts, so their edits re-run it
      const rule_files_text = computed(() =>
        (fs.value?.files ?? [])
          .filter((f: FileItem) => f.type === "sigma")
          .map((f: FileItem) => f.content)
          .join("\0"),
      );

      // Debounce timer for evaluation
      let evalTimeout: ReturnType<typeof setTimeout> | null = null;

      // Re-evaluate whenever the Sigma rule YAML, sample data, pipelines, or filters change
      watch(
        [file_content, current_data, pipeline_yamls, filter_yamls, evaluatorReady, rule_files_text, started],
        () => {
          if (evalTimeout) clearTimeout(evalTimeout);
          evalTimeout = setTimeout(() => runEvaluation(), 300);
        },
        { deep: false },
      );

      // Each run gets a number; a run whose input has since changed (a newer
      // run started) drops its answers instead of overwriting newer ones.
      let evalRun = 0;

      async function runEvaluation() {
        const run = ++evalRun;
        const isStale = () => run !== evalRun;
        const ruleYaml = file_content.value;
        const eventsJson = current_data.value;

        // Need both a rule and data to evaluate
        if (!ruleYaml || !eventsJson) {
          search_results.value = null;
          is_searching.value = false;
          search_error.value = "";
          return;
        }

        if (!started.value) return;
        const rsigmaEvaluator = getEvaluator();
        if (!evaluatorReady.value) {
          search_error.value = "rsigma engine is still loading...";
          return;
        }

        is_searching.value = true;
        search_error.value = "";

        try {
          const pipelines = pipeline_files.value;
          if (/^correlation:/m.test(ruleYaml)) {
            const result = await evaluateCorrelation(ruleYaml, eventsJson);
            if (isStale()) return;
            unsupported_pipelines.value = [];
            search_results.value = result;
            if (result.error) search_error.value = result.error;
            return;
          }
          let result = await rsigmaEvaluator.evaluate(
            ruleYaml,
            eventsJson,
            pipelines.map((f) => f.content),
            filter_yamls.value,
          );
          if (isStale()) return;

          // rsigma supports fewer pipeline features than pySigma. Rather than
          // failing the whole evaluation, find the pipelines it rejects and
          // evaluate without them.
          const skipped: { name: string; error: string }[] = [];
          if (result.error && pipelines.length && /pipeline/i.test(result.error)) {
            const ruleAlone = await rsigmaEvaluator.evaluate(ruleYaml, "[{}]", [], []);
            if (isStale()) return;
            if (!ruleAlone.error) {
              const usable: string[] = [];
              for (const file of pipelines) {
                const probe = await rsigmaEvaluator.evaluate(ruleYaml, "[{}]", [file.content], []);
                if (isStale()) return;
                if (probe.error) skipped.push({ name: file.name, error: probe.error });
                else usable.push(file.content);
              }
              if (skipped.length) {
                result = await rsigmaEvaluator.evaluate(ruleYaml, eventsJson, usable, filter_yamls.value);
                if (isStale()) return;
              }
            }
          }
          unsupported_pipelines.value = skipped;
          search_results.value = result;
          if (result.error) {
            search_error.value = result.error;
          }
        } catch (e) {
          if (isStale()) return;
          search_error.value = e instanceof Error ? e.message : String(e);
          search_results.value = null;
        } finally {
          if (!isStale()) is_searching.value = false;
        }
      }

      /**
       * A correlation rule counts other rules, so it is replayed together with
       * the workspace's rules it names. A match is the event that completed
       * the condition, with the group's values as its matched fields.
       */
      async function evaluateCorrelation(ruleYaml: string, eventsJson: string): Promise<RsigmaEvalResult> {
        const empty = { matches: [], stats: { totalMatches: 0, totalRecords: 0 }, fieldAnalysis: { ruleFields: [], dataFields: [], missingFields: [] } };
        const files = (fs.value?.files ?? []).filter((f: FileItem) => f.type === "sigma" && f.content.trim());
        const rules = correlationYaml(
          ruleYaml,
          files.map((f: FileItem) => f.content),
        );
        if ("error" in rules) return { ...empty, error: rules.error };

        const result = await correlateData(rules.yaml, eventsJson, (events) =>
          getEvaluator().correlate(
            rules.yaml,
            events,
            pipeline_files.value.map((f) => f.content),
            filter_yamls.value,
          ),
        );
        if (result.error) return { ...empty, error: result.error };
        const stats = { totalMatches: result.correlations.length, totalRecords: result.totalRecords };
        if (result.totalRecords && result.noTimestamp === result.totalRecords)
          return {
            ...empty,
            stats,
            error:
              "These events carry no time (@timestamp, timestamp, EventTime, TimeCreated or eventTime), so the correlation's time window cannot be applied.",
          };
        return {
          ...empty,
          stats,
          matches: result.correlations.map((c) => ({
            event: c.event ?? {},
            index: c.index,
            matched_rules: [
              {
                rule_title: c.rule_title,
                rule_id: c.rule_id,
                level: c.level,
                tags: c.tags,
                matched_selections: [],
                matched_fields: (c.group_key ?? []).map(([field, value]) => ({ field, value })),
              },
            ],
          })),
        };
      }

      // ── Auto-load SigmaHQ validation / regression test data ────────
      // When the active rule YAML contains a `regression_tests_path` field,
      // fetch the info.yml from SigmaHQ, parse it, then fetch the
      // corresponding validation JSON and auto-load it into the data store.
      const validation_loading = ref(false);
      const validation_error = ref("");
      let lastValidationPath = "";

      /**
       * Extract `regression_tests_path` from the rule YAML via simple regex.
       * Avoids pulling in js-yaml for this one field.
       */
      function extractRegressionTestsPath(yaml: string): string | null {
        const match = yaml.match(/^regression_tests_path:\s*(.+)$/m);
        return match ? match[1].trim() : null;
      }

      /**
       * Extract the rule `id` from the YAML content.
       */
      function extractRuleId(yaml: string): string | null {
        const match = yaml.match(/^id:\s*(.+)$/m);
        return match ? match[1].trim() : null;
      }

      /**
       * Extract the rule `title` from the YAML content.
       */
      function extractRuleTitle(yaml: string): string | null {
        const match = yaml.match(/^title:\s*(.+)$/m);
        return match ? match[1].trim() : null;
      }

      /**
       * Flatten a Windows Event XML-to-JSON structure into a flat object
       * suitable for Sigma rule evaluation.
       *
       * Input shape (from EVTX-to-JSON converters):
       *   { "Event": { "System": { ... }, "EventData": { ... } } }
       *
       * Output: flat object with EventData fields + key System fields hoisted
       * to the top level, matching what Sigma rules expect.
       */
      function flattenWindowsEvent(event: any): any {
        if (!event || typeof event !== "object") return event;

        // Not a Windows Event structure -- return as-is
        const evt = event.Event ?? event;
        if (!evt || typeof evt !== "object") return event;
        const system = evt.System;
        const eventData = evt.EventData;
        if (!system && !eventData) return event;

        const flat: Record<string, any> = {};

        // Hoist EventData fields to top level
        if (eventData && typeof eventData === "object") {
          for (const [key, value] of Object.entries(eventData)) {
            flat[key] = value;
          }
        }

        // Hoist key System fields
        if (system && typeof system === "object") {
          if (system.EventID != null) flat.EventID = system.EventID;
          if (system.Channel != null) flat.Channel = system.Channel;
          if (system.Computer != null) flat.Computer = system.Computer;
          if (system.Level != null) flat.Level = system.Level;
          if (system.Task != null) flat.Task = system.Task;
          if (system.Opcode != null) flat.Opcode = system.Opcode;
          if (system.Keywords != null) flat.Keywords = system.Keywords;
          if (system.EventRecordID != null) flat.EventRecordID = system.EventRecordID;

          // Provider name
          const providerName = system.Provider?.["#attributes"]?.Name ?? system.Provider?.Name;
          if (providerName) flat.Provider_Name = providerName;

          // TimeCreated
          const systemTime = system.TimeCreated?.["#attributes"]?.SystemTime ?? system.TimeCreated?.SystemTime;
          if (systemTime && !flat.UtcTime) flat.SystemTime = systemTime;

          // Security UserID
          const userId = system.Security?.["#attributes"]?.UserID ?? system.Security?.UserID;
          if (userId) flat.SecurityUserID = userId;

          // Execution ProcessID / ThreadID
          const procId = system.Execution?.["#attributes"]?.ProcessID ?? system.Execution?.ProcessID;
          const threadId = system.Execution?.["#attributes"]?.ThreadID ?? system.Execution?.ThreadID;
          if (procId != null) flat.ExecutionProcessID = procId;
          if (threadId != null) flat.ExecutionThreadID = threadId;
        }

        return flat;
      }

      /**
       * Split concatenated JSON text into individual JSON strings.
       * Handles: single object, JSON array, NDJSON, and concatenated
       * pretty-printed JSON (e.g. `{ ... }\n{ ... }`).
       */
      function splitJsonObjects(text: string): string[] {
        // First, try parsing as a single valid JSON value
        try {
          const parsed = JSON.parse(text);
          if (Array.isArray(parsed)) return parsed.map((o) => JSON.stringify(o));
          return [JSON.stringify(parsed)];
        } catch {
          // Not a single valid JSON value
        }

        // Try NDJSON: if every non-empty line parses independently
        const lines = text.split("\n").filter((l) => l.trim());
        const ndjsonAttempt: string[] = [];
        let isNdjson = true;
        for (const line of lines) {
          try {
            JSON.parse(line);
            ndjsonAttempt.push(line);
          } catch {
            isNdjson = false;
            break;
          }
        }
        if (isNdjson && ndjsonAttempt.length > 0) return ndjsonAttempt;

        // Concatenated pretty-printed JSON: use brace-depth tracking to
        // find boundaries between top-level objects.
        const objects: string[] = [];
        let depth = 0;
        let start = -1;
        let inString = false;
        let escape = false;

        for (let i = 0; i < text.length; i++) {
          const ch = text[i];
          if (escape) {
            escape = false;
            continue;
          }
          if (ch === "\\") {
            if (inString) escape = true;
            continue;
          }
          if (ch === '"') {
            inString = !inString;
            continue;
          }
          if (inString) continue;

          if (ch === "{") {
            if (depth === 0) start = i;
            depth++;
          } else if (ch === "}") {
            depth--;
            if (depth === 0 && start >= 0) {
              objects.push(text.slice(start, i + 1));
              start = -1;
            }
          }
        }

        return objects.length > 0 ? objects : [text];
      }

      /**
       * Normalize validation JSON: parse, flatten nested Windows Event
       * structures, and return NDJSON suitable for rsigma evaluation.
       *
       * Handles single objects, arrays, NDJSON, and concatenated
       * pretty-printed JSON from SigmaHQ regression data.
       */
      function normalizeValidationJson(jsonText: string): string {
        const jsonStrings = splitJsonObjects(jsonText);

        return jsonStrings
          .map((s) => {
            try {
              const obj = JSON.parse(s);
              return JSON.stringify(flattenWindowsEvent(obj));
            } catch {
              return s;
            }
          })
          .join("\n");
      }

      const holdsOtherData = () => !!ownDataStore.current_data_frame && !ownDataStore.validation_metadata;

      async function fetchValidationData(ruleYaml: string) {
        const regressionPath = extractRegressionTestsPath(ruleYaml);
        if (!regressionPath) {
          // No regression_tests_path in this rule -- nothing to do
          return;
        }

        // Events that came from somewhere else (an upload, a docs example, a lab recording) stay
        if (holdsOtherData()) return;

        // Avoid re-fetching for the same path, or for a sample still loaded from an earlier visit
        if (regressionPath === lastValidationPath || regressionPath === ownDataStore.validation_metadata?.regressionTestsPath) return;
        lastValidationPath = regressionPath;

        const ruleId = extractRuleId(ruleYaml);
        const ruleTitle = extractRuleTitle(ruleYaml) || "Unknown";
        if (!ruleId) return;

        validation_loading.value = true;
        validation_error.value = "";

        try {
          // Fetch info.yml from jsDelivr CDN
          const infoDir = regressionPath.replace(/\/info\.yml$/, "");
          const infoUrl = `https://cdn.jsdelivr.net/gh/SigmaHQ/sigma@master/${regressionPath}`;
          const infoResp = await fetch(infoUrl);
          if (!infoResp.ok) {
            throw new Error(`Failed to fetch info.yml: ${infoResp.status}`);
          }
          const infoText = await infoResp.text();

          // Parse the info.yml to extract test metadata.
          // We use simple regex parsing to avoid importing js-yaml at runtime.
          let testName = "Validation Test";
          let expectedMatchCount = 0;
          let provider = "";

          // Extract first regression test info
          const nameMatch = infoText.match(/- name:\s*(.+)/);
          if (nameMatch) testName = nameMatch[1].trim();

          const matchCountMatch = infoText.match(/match_count:\s*(\d+)/);
          if (matchCountMatch) expectedMatchCount = parseInt(matchCountMatch[1], 10);

          const providerMatch = infoText.match(/provider:\s*(.+)/);
          if (providerMatch) provider = providerMatch[1].trim();

          // Fetch the validation JSON: {info_dir}/{rule_id}.json
          const jsonUrl = `https://cdn.jsdelivr.net/gh/SigmaHQ/sigma@master/${infoDir}/${ruleId}.json`;
          const jsonResp = await fetch(jsonUrl);
          if (!jsonResp.ok) {
            throw new Error(`Failed to fetch validation JSON: ${jsonResp.status}`);
          }
          const jsonText = await jsonResp.text();

          // Normalize: flatten nested Windows Event XML-to-JSON structures
          // so that fields like EventData.TargetObject become top-level,
          // matching what Sigma rules expect.
          const normalizedData = normalizeValidationJson(jsonText);

          // The rule may have changed while fetching: only load data for the
          // rule still being edited, into this workspace's data store.
          const stillActive = extractRegressionTestsPath(file_content.value ?? "") === regressionPath && !holdsOtherData();
          const ds = ownDataStore;
          if (!stillActive) {
            if (lastValidationPath === regressionPath) lastValidationPath = "";
          } else {
            const metadata: ValidationMetadata = {
              ruleId,
              ruleTitle,
              testName,
              expectedMatchCount,
              provider,
              regressionTestsPath: regressionPath,
            };
            ds.setValidationData(normalizedData, metadata);
          }
        } catch (e) {
          // fetch() throws a TypeError when the network fails: let the next edit or visit try again
          if (e instanceof TypeError && lastValidationPath === regressionPath) lastValidationPath = "";
          validation_error.value = e instanceof Error ? e.message : String(e);
          console.warn("Failed to load SigmaHQ validation data:", validation_error.value);
        } finally {
          validation_loading.value = false;
        }
      }

      // Watch for rule content changes and auto-fetch validation data
      let validationTimeout: ReturnType<typeof setTimeout> | null = null;
      watch(
        file_content,
        (newContent) => {
          if (validationTimeout) clearTimeout(validationTimeout);
          if (!newContent) {
            lastValidationPath = "";
            return;
          }
          // Debounce to avoid fetching on every keystroke
          validationTimeout = setTimeout(() => fetchValidationData(newContent), 500);
        },
        { immediate: true },
      );

      // The store outlives the component that first used it: clean up with the store ($dispose)
      onScopeDispose(() => {
        if (evalTimeout) clearTimeout(evalTimeout);
        if (validationTimeout) clearTimeout(validationTimeout);
      });

      // Track selected pipelines
      const selected_pipelines = ref<string[]>([]);

      // ── Output format and backend options, remembered per SIEM ─────
      const output_formats = ref<Record<string, string>>({});
      const backend_options = ref<Record<string, Record<string, unknown>>>({});

      const selected_format = computed<string>({
        get: () => {
          const format = output_formats.value[selected_siem.value] || DEFAULT_OUTPUT_FORMATS[selected_siem.value] || "default";
          // A format the backend no longer offers (e.g. after a stack change) falls back
          const offered = backend_description.value?.formats;
          return offered && !(format in offered) ? "default" : format;
        },
        set: (format) => {
          output_formats.value = { ...output_formats.value, [selected_siem.value]: format };
        },
      });

      const selected_backend_options = computed<Record<string, unknown>>({
        get: () => backend_options.value[selected_siem.value] ?? {},
        set: (options) => {
          backend_options.value = { ...backend_options.value, [selected_siem.value]: options };
        },
      });

      // ── Targets beside the selected one ────────────────────────────
      /** Shown in columns next to the query */
      const compare_targets = ref<string[]>([]);
      /** The built-in pipeline each of them uses */
      const compare_pipelines = ref<Record<string, string>>({});
      /** What this workspace's active rule converts with for any target: its own remembered settings, and the files that apply to it */
      function conversionFor(target: string): ConversionInput {
        const selected = target === selected_siem.value;
        return {
          rule: file_content.value ?? "",
          target,
          pipelines: selected ? selected_pipelines.value : compare_pipelines.value[target] ? [compare_pipelines.value[target]] : [],
          pipelineYamls: pipelineFilesFor(target).map((f) => f.content),
          filterYaml: filter_yaml.value,
          format: output_formats.value[target] || DEFAULT_OUTPUT_FORMATS[target] || "default",
          options: backend_options.value[target] ?? {},
        };
      }

      // What the selected SIEM's backend offers (formats, options). Loaded
      // once the engine is ready; describing installs the backend if needed.
      const backend_description = ref<BackendDescription | null>(null);
      const backend_description_error = ref("");
      const descriptionCache = new Map<string, BackendDescription>();
      watch(
        [selected_siem, isReady, started],
        async ([siem, ready, active]) => {
          const cached = descriptionCache.get(siem);
          backend_description.value = cached ?? null;
          backend_description_error.value = "";
          const converter = active && ready ? getConverter() : null;
          if (cached || !converter) return;
          const result = await converter.describeBackend(siem);
          if (selected_siem.value !== siem) return;
          if (result.success && result.description) {
            descriptionCache.set(siem, result.description);
            backend_description.value = result.description;
          } else {
            backend_description_error.value = result.error ?? "Could not describe backend";
          }
        },
        { immediate: true },
      );

      // Function to update selected pipelines
      function updateSelectedPipelines(pipelines: string[]) {
        selected_pipelines.value = pipelines;
      }

      // Fields of the converted rule and their names in the output
      const siem_fields = ref<FieldMapping[]>([]);

      // Exclude matching events from the active rule through a Sigma filter
      // file (one per rule, "<rule>_exclusions"), creating it on first use.
      /**
       * Write a file made for the active rule (`<rule>_<suffix>`): `build`
       * gets the rule's id and title, and the file's content if it exists.
       * A rule without an id gets one, since filters and pipelines refer to it.
       */
      function writeRuleFile(
        suffix: string,
        type: "filter" | "pipeline",
        build: (rule: { id: string; title?: string; logsource: Record<string, unknown> }, existing?: string) => string,
      ): { success: boolean; fileName?: string; fileId?: string; error?: string } {
        const ruleFile = fs.value.getFile(active_sigma_rule_file_id.value);
        if (!ruleFile) return { success: false, error: "No active rule" };
        let info = ruleInfo(ruleFile.content);
        if (!info) return { success: false, error: "The rule does not parse" };
        if (!info.id) {
          fs.value.updateFile(ruleFile.id, withRuleId(ruleFile.content));
          info = ruleInfo(fs.value.getFile(ruleFile.id)!.content)!;
        }
        const fileName = `${ruleFile.name}_${suffix}`;
        const existing = fs.value.files.find((f: FileItem) => f.type === type && f.name === fileName);
        const content = build({ ...info, id: info.id! }, existing?.content);
        let fileId = existing?.id;
        if (existing) {
          fs.value.updateFile(existing.id, content);
          // The action is meant to change the query, so a file that was turned off applies again
          existing.off = false;
        } else {
          const previous = fs.value.currentlyOpenFileId;
          fileId = fs.value.addFile({ name: fileName, content, type });
          if (previous) fs.value.openFile(previous);
        }
        return { success: true, fileName, fileId };
      }

      /** Exclude events by a field's value, in the rule's exclusions filter. */
      function addExclusion(exclusion: Exclusion | Exclusion[]) {
        return writeRuleFile("exclusions", "filter", (rule, existing) => exclusionFilter(rule, exclusion, existing));
      }

      /** Remove a field (by its rule and output names) from the rule's query, with a pipeline. */
      function removeField(fields: string[]) {
        return writeRuleFile("removed_fields", "pipeline", (rule, existing) => dropFieldPipeline(rule, fields, existing));
      }

      /**
       * Rename a field for rules with the active rule's logsource, in a
       * pipeline: the entry of a step that already renames it for this rule
       * and SIEM, or added to a step with the same scope, or a new one (see
       * planRename). Returns the file and the key whose value is the new name.
       */
      function renameField(field: string, output: string) {
        const pipelines = (fs.value?.files ?? []).filter((f: FileItem) => f.type === "pipeline" && !f.off);
        const plan = planRename(pipelines, field, output, suggestName(field), {
          rule: parseRule(fs.value.getFile(active_sigma_rule_file_id.value)?.content ?? ""),
          siem: selected_siem.value,
        });
        if (plan.kind === "update") fs.value.updateFile(plan.fileId, plan.content);
        const fileId = plan.kind === "create" ? fs.value.addFile({ name: plan.name, content: plan.content, type: "pipeline" }) : plan.fileId;
        const fileName = fs.value.getFile(fileId)?.name ?? "";
        return { kind: plan.kind, fileId, fileName, key: plan.key, scope: plan.scope };
      }

      // Every filter file, as one YAML stream
      const filter_yaml = computed(() =>
        (fs.value?.files ?? [])
          .filter((f: FileItem) => f.type === "filter" && !f.off)
          .map((f) => f.content)
          .join("\n---\n"),
      );

      const online = useOnline();
      // Async computed property for SIEM query
      const siem_query = computedAsync(async () => {
        if (!started.value || !file_content.value) {
          return "";
        }

        // A conversion that failed for want of a connection runs again with one
        void online.value;

        // Get pipeline and filter YAML content from files
        const pipelineYmls = pipeline_yamls.value;
        const filterYml = filter_yaml.value;

        const query =
          (await convert(
            file_content.value || "",
            selected_siem.value,
            selected_pipelines.value,
            pipelineYmls,
            filterYml,
            selected_format.value,
            selected_backend_options.value,
          )) ?? "";

        return query;
      }, "");

      // Conversion function that uses the converter interface
      async function convert(
        rule: string,
        target: string,
        pipeline: string[],
        pipelineYmls: string[],
        filterYml: string,
        format: string = "default",
        backendOptions: Record<string, unknown> = {},
      ): Promise<string | undefined> {
        const converter = getConverter(target);
        if (!converter) return "";
        try {
          const result = await converter.convert(rule, target, pipeline, pipelineYmls, filterYml, format, "", backendOptions);

          if (result.error) {
            siem_conversion_error.value = offlineProblem(target, converter.getStatus().installedBackends, result.error) ?? result.error;
            return siem_query.value;
          }

          siem_conversion_error.value = "";
          siem_fields.value = result.fields ?? [];
          return result.query;
        } catch (e) {
          console.error("Error in convert function:", e);
          siem_conversion_error.value = e instanceof Error ? e.message : String(e);
          return "";
        }
      }

      // Convert any rule with the current target, format, pipelines, filters
      // and backend options, without touching the editor's output or error.
      // Used for bulk conversion.
      async function convertWithCurrentSettings(rule: string): Promise<{ query?: string; error?: string }> {
        const converter = getConverter(selected_siem.value);
        if (!converter) return { error: "The converter is not ready yet" };
        try {
          const result = await converter.convert(
            rule,
            selected_siem.value,
            selected_pipelines.value,
            pipeline_yamls.value,
            filter_yaml.value,
            selected_format.value,
            "",
            selected_backend_options.value,
          );
          if (!result.error) return { query: result.query ?? "" };
          return { error: offlineProblem(selected_siem.value, converter.getStatus().installedBackends, result.error) ?? result.error };
        } catch (e) {
          return { error: e instanceof Error ? e.message : String(e) };
        }
      }

      // Fetch the pipelines available for a given target via the converter.
      // Exposed so UI components (e.g. PipelineSelector) can query pipelines
      // through the shared converter instance instead of a standalone helper.
      async function getAvailablePipelines(target: string): Promise<{ success: boolean; pipelines: string[]; error?: string }> {
        return getConverter(target)?.getAvailablePipelines(target) ?? { success: false, pipelines: [] };
      }

      // Copy a built-in pipeline into the workspace as an editable pipeline
      // file, and stop using the built-in so the copy takes its place.
      async function ejectPipeline(name: string): Promise<{ success: boolean; fileId?: string; skipped?: string[]; error?: string }> {
        const converter = getConverter(selected_siem.value);
        if (!converter) return { success: false, error: "The converter is not ready yet" };
        const result = await converter.exportPipeline(selected_siem.value, name);
        if (!result.success || !result.yaml) {
          return { success: false, error: result.error ?? "Could not export the pipeline" };
        }
        const fileId = fs.value.addFile({ name: `${name}_pipeline`, content: result.yaml, type: "pipeline" });
        selected_pipelines.value = selected_pipelines.value.filter((p) => p !== name);
        return { success: true, fileId, skipped: result.skipped ?? [] };
      }

      return {
        start,
        convert,
        getAvailablePipelines,
        compare_targets,
        compare_pipelines,
        conversionFor,
        ejectPipeline,
        siem_fields,
        addExclusion,
        removeField,
        renameField,
        pipeline_files,
        convertWithCurrentSettings,
        siem_query,
        siem_conversion_error,
        selected_siem,
        active_sigma_rule_file_id,
        followOpenRule,
        selected_pipelines,
        updateSelectedPipelines,
        output_formats,
        backend_options,
        selected_format,
        selected_backend_options,
        backend_description,
        backend_description_error,
        isReady,
        // rsigma evaluation state
        search_results,
        is_searching,
        search_error,
        unsupported_pipelines,
        is_data_loaded,
        data_loading_error,
        // SigmaHQ validation data state
        validation_loading,
        validation_error,
      };
    },
    {
      persist: {
        // Only persist user settings, not transient evaluation state
        pick: ["selected_siem", "selected_pipelines", "output_formats", "backend_options", "compare_targets", "compare_pipelines", "active_sigma_rule_file_id"],
        // A rule imported before this store started is open, though the saved id is still the last
        // one's. Changes are saved only once the store is set up, so this waits for that.
        afterHydrate: ({ store }) => queueMicrotask(() => store.followOpenRule()),
      },
    },
  );
}
