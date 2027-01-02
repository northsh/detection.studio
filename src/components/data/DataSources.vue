<script setup lang="ts">
/** The Data pane without data: a file to upload, or a recorded attack that suits the rule */
import { computed, reactive } from "vue";
import { LoaderCircle, Upload } from "lucide-vue-next";
import { Button } from "@/components/ui/button";
import { useDatasets } from "@/composables/useDatasets";
import { useDataUpload } from "@/composables/useDataUpload";
import { useWorkspaceStore } from "@/stores/WorkspaceStore";

const store = useWorkspaceStore();
const sigma = computed(() => store.currentWorkspace.sigmaStore());
const { open: upload, reading } = useDataUpload();
const { text, hasRule, techniques, datasets, error, opening, open } = useDatasets();

const hasOwnTest = computed(() => /^regression_tests_path:\s*\S/m.test(text.value));

const groups = computed(() => {
  const all = datasets.value ?? [];
  const tagged = all.filter((d) => !d.matched && d.tagged);
  return [
    { id: "matched", title: "Attack recordings the rule matches", rows: all.filter((d) => d.matched) },
    { id: "tagged", title: `Recordings of ${techniques.value.join(", ")} it does not match`, rows: tagged },
    { id: "log", title: "Other recordings in the same log", rows: all.filter((d) => !d.matched && !d.tagged) },
  ].filter((g) => g.rows.length);
});
const FIRST = 6;
const shown = reactive<Record<string, number>>({});
const events = (n: number) => `${n} event${n === 1 ? "" : "s"}`;
</script>

<template>
  <div class="min-h-0 flex-1 overflow-y-auto text-sm" data-test-id="data-sources">
    <div class="flex flex-wrap items-center gap-x-3 gap-y-2 border-b px-3 py-3">
      <Button variant="outline" size="sm" :disabled="reading" @click="upload()">
        <LoaderCircle v-if="reading" class="size-4 animate-spin" /><Upload v-else class="size-4" />{{ reading ? "Reading the file" : "Upload events" }}
      </Button>
      <p class="text-xs text-muted-foreground">JSON, NDJSON, CSV or EVTX, also as .gz. Files stay in the browser.</p>
    </div>

    <section v-if="hasOwnTest" class="border-b py-2">
      <h3 class="px-3 py-1 text-xs font-medium text-muted-foreground">SigmaHQ's test for this rule</h3>
      <button type="button" class="source-row" :disabled="sigma.validation_loading" @click="sigma.loadValidationData()">
        <span class="min-w-0 flex-1">Load the test events</span>
        <LoaderCircle v-if="sigma.validation_loading" class="size-3.5 shrink-0 animate-spin text-muted-foreground" />
      </button>
      <p v-if="sigma.validation_error" class="px-3 py-1 text-xs text-destructive">{{ sigma.validation_error }}</p>
    </section>

    <template v-if="hasRule">
      <p v-if="error" class="px-3 py-3 text-xs break-words text-destructive">{{ error }}</p>
      <p v-else-if="!datasets" class="flex items-center gap-1.5 px-3 py-3 text-xs text-muted-foreground">
        <LoaderCircle class="size-3 animate-spin" />Running the rule on Labs' recordings
      </p>
      <p v-else-if="!datasets.length" class="px-3 py-3 text-xs text-muted-foreground">Labs has no recordings for this log source.</p>
      <section v-for="g in error ? [] : groups" :key="g.id" class="py-2 not-last:border-b" :data-test-id="`datasets-${g.id}`">
        <h3 class="flex items-baseline gap-2 px-3 py-1 text-xs font-medium text-muted-foreground">
          <span class="min-w-0">{{ g.title }}</span
          ><span class="ml-auto shrink-0 tabular-nums">{{ g.rows.length }}</span>
        </h3>
        <ul>
          <li v-for="d in g.rows.slice(0, shown[g.id] ?? FIRST)" :key="d.id">
            <button type="button" class="source-row" :disabled="!!opening" :title="`Load ${d.id} as sample data`" @click="open(d)">
              <span class="min-w-0 flex-1">
                <span class="block leading-snug">{{ d.name }}</span>
                <span class="block text-xs text-muted-foreground">{{ d.id }}</span>
              </span>
              <LoaderCircle v-if="opening === d.id" class="size-3.5 shrink-0 animate-spin text-muted-foreground" />
              <span v-else class="shrink-0 text-xs text-muted-foreground tabular-nums">
                <template v-if="d.matched"
                  ><span class="font-semibold text-emerald-700 dark:text-emerald-400">{{ d.matched }}</span> of </template
                >{{ events(d.total) }}
              </span>
            </button>
          </li>
        </ul>
        <button
          v-if="g.rows.length > (shown[g.id] ?? FIRST)"
          type="button"
          class="px-3 py-2 text-xs font-medium text-primary underline-offset-2 hover:underline"
          @click="shown[g.id] = (shown[g.id] ?? FIRST) + 25"
        >
          Show {{ Math.min(25, g.rows.length - (shown[g.id] ?? FIRST)) }} more
        </button>
      </section>
    </template>
  </div>
</template>

<style scoped>
@reference "../../assets/index.css";
.source-row {
  @apply flex min-h-10 w-full items-center gap-3 px-3 py-1.5 text-left hover:bg-muted/60 disabled:opacity-60;
}
</style>
