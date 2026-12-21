<script lang="ts" setup>
/**
 * The Studio's sample data pane: one line of status, the notices that need
 * action, then the events (matched or all), the fields and the raw text.
 */
import { computed, ref } from "vue";
import { useFileDialog } from "@vueuse/core";
import { CircleAlert, LoaderCircle, TriangleAlert, Upload, X } from "lucide-vue-next";
import DataEvents from "@/components/data/DataEvents.vue";
import DataFields from "@/components/data/DataFields.vue";
import DataRaw from "@/components/data/DataRaw.vue";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { handleDataFile } from "@/lib/dataFileHandler";
import { gradeExpectations } from "@/lib/docsExamples";
import { fieldStats, parseSample } from "@/lib/sampleData";
import { SigmaRule, detectionKey, type Condition } from "@/lib/sigmaEdit";
import { useWorkspaceStore } from "@/stores/WorkspaceStore";
import { toast } from "vue-sonner";

const workspace = useWorkspaceStore();
const data = computed(() => workspace.currentWorkspace?.dataStore());
const sigma = computed(() => workspace.currentWorkspace?.sigmaStore());
const activeTab = ref("events");

// Conditions built from an event in the table become an edit of the open rule, an entry in its filter file, or a new rule
const files = computed(() => workspace.currentWorkspace?.fileStore());
const activeRule = computed(() => {
  const file = files.value?.getFile(sigma.value?.active_sigma_rule_file_id ?? null);
  return file?.type === "sigma" ? file : undefined;
});
const words = (conditions: Condition[]) => conditions.map((c) => `${detectionKey(c)}: ${c.value}`).join(", ");
function craft(action: "require" | "exclude" | "new", conditions: Condition[]) {
  const fs = files.value;
  if (!fs || !sigma.value) return;
  try {
    if (action === "new") {
      const source = activeRule.value ? SigmaRule.parse(activeRule.value.content).logsource : {};
      const rule = SigmaRule.create({ title: `Events where ${words(conditions)}`.slice(0, 80), logsource: source, conditions });
      const taken = new Set(fs.files.filter((f) => f.type === "sigma").map((f) => f.name));
      let name = `rule_from_${conditions[0].field.toLowerCase().replace(/\W+/g, "_")}`;
      for (let n = 2; taken.has(name); n++) name = name.replace(/(_\d+)?$/, `_${n}`);
      fs.addFile({ name, content: rule.toString(), type: "sigma" });
      toast(`New rule ${name}`, { description: "Set its title and logsource before you ship it." });
      return;
    }
    const file = activeRule.value;
    if (!file) return void toast.error("Open a Sigma rule first");
    if (action === "require") {
      const rule = SigmaRule.parse(file.content);
      const selection = rule.require(conditions);
      fs.updateFile(file.id, rule.toString());
      toast(`Added to ${selection} in ${file.name}`, { description: words(conditions) });
      return;
    }
    // One entry: an event is dropped when it meets every condition
    const result = sigma.value.addExclusion(
      conditions.map((c) => ({ field: c.field, modifier: c.modifier, value: c.value === null ? "null" : String(c.value) })),
    );
    if (!result.success) return void toast.error("Could not add the exclusion", { description: result.error });
    const fileName = result.fileName ?? "";
    toast(`Excluding events where ${words(conditions)}`, { description: `Added to ${fileName}.` });
  } catch (e) {
    toast.error("The rule was not changed", { description: e instanceof Error ? e.message : String(e) });
  }
}

const { open: openFileUpload, onChange: onFileChange } = useFileDialog({
  accept: "text/csv,.csv,application/x-evtx,.evtx,application/json,.ndjson,.jsonl",
  directory: false,
});
onFileChange(async (files: FileList | null) => {
  if (!files?.length) return;
  const result = await handleDataFile(files[0]);
  data.value?.setCurrentDataFrame(result.content);
});

const text = computed(() => data.value?.current_data_frame ?? "");
const searchResults = computed(() => sigma.value?.search_results ?? null);
const unsupportedPipelines = computed(() => sigma.value?.unsupported_pipelines ?? []);
const fieldAnalysis = computed(() => searchResults.value?.fieldAnalysis ?? null);
const matches = computed(() => searchResults.value?.matches ?? []);

// Every event, for the table. Files past this size list their matches only: parsing them would stall the page.
const PARSE_LIMIT = 12_000_000;
const parsed = computed(() => (text.value.length > PARSE_LIMIT ? null : parseSample(text.value)));
// Field statistics come from every event when the table has them, otherwise from the matched ones
const stats = computed(() => fieldStats(parsed.value?.events ?? matches.value.map((m) => m.event)));
const statsTotal = computed(() => parsed.value?.events.length ?? matches.value.length);

const totalRecords = computed(() => searchResults.value?.stats.totalRecords ?? parsed.value?.events.length ?? null);
const totalMatches = computed(() => searchResults.value?.stats.totalMatches ?? null);

function size(bytes: number) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(bytes < 10240 ? 1 : 0)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

// SigmaHQ regression test data loaded with the rule
const validationMetadata = computed(() => data.value?.validation_metadata ?? null);
const validationLoading = computed(() => sigma.value?.validation_loading ?? false);
const validationError = computed(() => sigma.value?.validation_error ?? "");
const validationResult = computed(() => {
  if (!validationMetadata.value || !searchResults.value) return null;
  const expected = validationMetadata.value.expectedMatchCount;
  const actual = searchResults.value.stats?.totalMatches ?? 0;
  return { expected, actual, passed: actual === expected };
});

// A docs example's events carry what the page expects of each: "N/M as expected", as on the page
const expectations = computed(() => data.value?.expectations ?? null);
const expectationGrade = computed(() => {
  if (!expectations.value?.length || !searchResults.value || sigma.value?.search_error) return null;
  const grade = gradeExpectations(
    expectations.value,
    matches.value.map((m) => m.index),
  );
  return grade.graded ? grade : null;
});
</script>

<template>
  <!-- contain: a wide table must not widen the page (the panes above it size from their content) -->
  <div class="flex h-full w-full flex-col overflow-hidden [contain:inline-size]" data-test-id="sample-data">
    <Tabs v-if="data?.current_data_frame" v-model="activeTab" class="flex min-h-0 min-w-0 flex-1 flex-col gap-0">
      <!-- One row: tabs, what the data holds, and its two actions -->
      <div class="flex h-10 shrink-0 items-center gap-3 border-b px-2">
        <TabsList class="h-7">
          <TabsTrigger value="events" class="px-2.5 text-xs">Events</TabsTrigger>
          <TabsTrigger value="fields" class="px-2.5 text-xs">
            Fields
            <span v-if="fieldAnalysis?.missingFields.length" class="font-semibold text-destructive tabular-nums">{{ fieldAnalysis.missingFields.length }}</span>
          </TabsTrigger>
          <TabsTrigger value="raw" class="px-2.5 text-xs">Raw</TabsTrigger>
        </TabsList>

        <p class="flex min-w-0 items-baseline gap-x-3 truncate text-xs text-muted-foreground" data-test-id="data-status">
          <span v-if="sigma?.data_loading_error" class="font-medium text-destructive">The data did not load</span>
          <span v-else-if="!sigma?.is_data_loaded || sigma?.is_searching" class="flex items-center gap-1.5 self-center">
            <LoaderCircle class="size-3 animate-spin" />{{ sigma?.is_data_loaded ? "Evaluating" : "Loading" }}
          </span>
          <template v-else>
            <span v-if="totalRecords !== null">
              <span class="font-medium text-foreground tabular-nums">{{ totalRecords.toLocaleString() }}</span> {{ totalRecords === 1 ? "event" : "events" }}
            </span>
            <span v-if="totalMatches !== null">
              <span class="font-medium tabular-nums" :class="totalMatches ? 'text-primary' : 'text-foreground'">{{ totalMatches.toLocaleString() }}</span>
              matched
            </span>
            <span v-else class="max-lg:hidden">Open a Sigma rule to evaluate it against these events</span>
          </template>
          <span class="tabular-nums max-sm:hidden">{{ size(text.length) }}</span>
        </p>

        <div class="ml-auto flex shrink-0 items-center gap-1">
          <Button class="h-7 gap-1.5 px-2 text-xs" size="sm" variant="ghost" @click="openFileUpload()"><Upload class="size-3.5" />Replace</Button>
          <Button class="h-7 gap-1.5 px-2 text-xs" size="sm" variant="ghost" @click="data.clearCurrentDataFrame()"><X class="size-3.5" />Clear</Button>
        </div>
      </div>

      <!-- Notices: only what is wrong or was asked for by the data's source -->
      <div class="shrink-0 empty:hidden">
        <p v-if="sigma?.data_loading_error" class="flex items-start gap-2 border-b px-3 py-1.5 text-xs text-destructive">
          <CircleAlert class="mt-px size-3.5 shrink-0" /><span class="font-mono break-all whitespace-pre-wrap">{{ sigma.data_loading_error }}</span>
        </p>
        <p v-if="sigma?.search_error" class="flex items-start gap-2 border-b px-3 py-1.5 text-xs">
          <CircleAlert class="mt-px size-3.5 shrink-0 text-destructive" />
          <span
            ><span class="font-medium">The rule was not evaluated.</span> <span class="text-muted-foreground">{{ sigma.search_error }}</span></span
          >
        </p>
        <div v-if="unsupportedPipelines.length" class="flex items-center gap-2 border-b px-3 py-1 text-xs" data-test-id="unsupported-pipelines">
          <TriangleAlert class="size-3.5 shrink-0 text-amber-600 dark:text-amber-500" />
          <p class="min-w-0 truncate">
            <span class="font-medium">Evaluated without {{ unsupportedPipelines.map((p) => p.name).join(", ") }}.</span>
            <span class="text-muted-foreground">
              The evaluator cannot run {{ unsupportedPipelines.length === 1 ? "this pipeline" : "these pipelines" }}. The SIEM query still uses
              {{ unsupportedPipelines.length === 1 ? "it" : "them" }}.</span
            >
          </p>
          <Dialog>
            <DialogTrigger as-child>
              <Button class="ml-auto h-6 shrink-0 px-2 text-xs" size="sm" variant="ghost">Details</Button>
            </DialogTrigger>
            <DialogContent class="sm:max-w-xl">
              <DialogHeader>
                <DialogTitle>Pipelines not supported for sample data</DialogTitle>
                <DialogDescription>
                  Sample data is evaluated in the browser by rsigma, which supports fewer pipeline features than pySigma. These pipelines were left out of the
                  evaluation, but still apply to the converted SIEM query.
                </DialogDescription>
              </DialogHeader>
              <ul class="flex max-h-[60dvh] flex-col gap-3 overflow-y-auto">
                <li v-for="p in unsupportedPipelines" :key="p.name" class="flex flex-col gap-1">
                  <span class="text-sm font-medium">{{ p.name }}</span>
                  <code class="text-xs break-words whitespace-pre-wrap text-muted-foreground">{{ p.error }}</code>
                </li>
              </ul>
            </DialogContent>
          </Dialog>
        </div>
        <p v-if="expectationGrade" class="flex items-baseline gap-2 border-b px-3 py-1.5 text-xs" data-test-id="docs-expectations">
          <span class="font-medium tabular-nums" :class="expectationGrade.wrong.length ? 'text-destructive' : ''">
            {{ expectationGrade.passing }}/{{ expectationGrade.graded }} as expected
          </span>
          <span class="min-w-0 truncate text-muted-foreground">
            <template v-if="expectationGrade.wrong.length">
              {{ expectationGrade.wrong.map((w) => `event ${w.index + 1} ${w.verdict === "missed" ? "should match" : "should be ignored"}`).join(", ") }}
            </template>
            <template v-else>The docs page says which of these events the rule should match.</template>
          </span>
        </p>
        <p v-if="validationMetadata || validationLoading || validationError" class="flex items-baseline gap-2 border-b px-3 py-1.5 text-xs">
          <template v-if="validationMetadata">
            <span class="font-medium" :class="validationResult && !validationResult.passed ? 'text-destructive' : ''">
              SigmaHQ regression test{{ validationResult ? (validationResult.passed ? " passed" : " failed") : "" }}
            </span>
            <span class="min-w-0 truncate text-muted-foreground">
              {{ validationMetadata.testName }}: expects {{ validationMetadata.expectedMatchCount }}
              {{ validationMetadata.expectedMatchCount === 1 ? "match" : "matches"
              }}<template v-if="validationResult">, got {{ validationResult.actual }}</template>
            </span>
          </template>
          <span v-else-if="validationLoading" class="text-muted-foreground">Loading the rule's SigmaHQ test data</span>
          <span v-if="validationError" class="text-destructive">{{ validationError }}</span>
        </p>
      </div>

      <TabsContent value="events" class="mt-0 min-h-0 min-w-0 flex-1">
        <DataEvents
          :events="parsed?.events ?? null"
          :truncated="parsed?.truncated ?? false"
          :matches="matches"
          :rule-fields="fieldAnalysis?.ruleFields ?? []"
          :stats="stats"
          :expectations="expectations"
          :wrong="expectationGrade?.wrong ?? []"
          :searching="!!sigma?.is_searching || !sigma?.is_data_loaded"
          :has-rule="!!activeRule"
          @craft="craft"
        />
      </TabsContent>
      <TabsContent value="fields" class="mt-0 min-h-0 min-w-0 flex-1">
        <DataFields
          :stats="stats"
          :total="statsTotal"
          :rule-fields="fieldAnalysis?.ruleFields ?? []"
          :missing-fields="fieldAnalysis?.missingFields ?? []"
          :data-fields="fieldAnalysis?.dataFields ?? []"
        />
      </TabsContent>
      <TabsContent value="raw" class="mt-0 min-h-0 min-w-0 flex-1">
        <DataRaw :text="text" />
      </TabsContent>
    </Tabs>
  </div>
</template>
