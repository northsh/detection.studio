<script setup lang="ts">
/** One target of the comparison: its query, the built-in pipeline it uses and its own error */
import { computed, onMounted, ref, watch } from "vue";
import { useClipboard } from "@vueuse/core";
import { PhCheck, PhCopy, PhPushPin, PhX } from "@phosphor-icons/vue";
import type { SigmaConverter } from "@northsh/pysigma-node";
import PrismEditor from "@/components/PrismEditor.vue";
import TargetSelect from "./TargetSelect.vue";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import type { TargetQuery } from "@/composables/useTargetQueries";
import { outputLanguageOf } from "@/lib/outputLanguage";
import { parseSigmaError } from "@/lib/sigmaError";

const props = defineProps<{ target: string; result?: TargetQuery; format: string; taken: string[]; converterFor: (target: string) => SigmaConverter | null }>();
const pipeline = defineModel<string>("pipeline", { default: "" });
const emit = defineEmits<{ change: [target: string]; remove: []; select: [] }>();

const language = computed(() => outputLanguageOf(props.target, props.format, props.result?.query ?? ""));
const error = computed(() => (props.result?.error ? parseSigmaError(props.result.error) : undefined));
const { copy, copied } = useClipboard({ source: () => props.result?.query ?? "", legacy: true });

const NONE = "none";
const pipelines = ref<string[]>([]);
async function load() {
  const target = props.target;
  const found = await props.converterFor(target)?.getAvailablePipelines(target);
  if (target === props.target) pipelines.value = found?.success ? [...found.pipelines].sort() : [];
}
onMounted(load);
watch(() => props.target, load);
</script>

<template>
  <div class="flex h-full min-w-64 flex-1 flex-col border-l first:border-l-0" :data-target="target" data-test-id="compare-column">
    <div class="flex h-7 shrink-0 items-center gap-0.5 border-b bg-(--pane-bar) pl-1 pr-0.5 text-xs">
      <TargetSelect :model-value="target" :taken="taken" @update:model-value="emit('change', $event)" />
      <Select v-if="pipelines.length" :model-value="pipeline || NONE" @update:model-value="pipeline = $event === NONE ? '' : String($event)">
        <SelectTrigger
          class="h-5.5! min-w-0 shrink gap-1 border-0 bg-transparent px-1.5 py-0 text-xs text-muted-foreground shadow-none dark:bg-transparent"
          aria-label="Built-in pipeline"
        >
          <span class="truncate"><SelectValue /></span>
        </SelectTrigger>
        <SelectContent>
          <SelectItem :value="NONE" class="text-xs">No built-in pipeline</SelectItem>
          <SelectItem v-for="p in pipelines" :key="p" :value="p" class="text-xs">{{ p }}</SelectItem>
        </SelectContent>
      </Select>
      <div class="ml-auto flex shrink-0">
        <button type="button" class="pane-button" title="Copy the query" aria-label="Copy the query" :disabled="!result?.query" @click="copy()">
          <PhCheck v-if="copied" /><PhCopy v-else />
        </button>
        <button type="button" class="pane-button" title="Make this the Studio's target" aria-label="Make this the Studio's target" @click="emit('select')">
          <PhPushPin />
        </button>
        <button type="button" class="pane-button" title="Remove" aria-label="Remove this target" @click="emit('remove')"><PhX /></button>
      </div>
    </div>
    <div v-if="error" class="min-h-0 flex-1 overflow-y-auto p-3 text-xs">
      <p class="font-medium text-destructive">{{ error.category }}</p>
      <p class="mt-1 break-words whitespace-pre-wrap">{{ error.message }}</p>
      <p v-if="error.hint" class="mt-1 text-muted-foreground">{{ error.hint }}</p>
    </div>
    <div v-else class="relative min-h-0 flex-1 transition-opacity" :class="result?.state === 'done' ? '' : 'opacity-55'">
      <PrismEditor
        :model-value="result?.query ?? ''"
        read-only
        word-wrap
        :language="language"
        class="h-full w-full overflow-x-hidden overflow-y-auto text-xs"
      />
      <p v-if="!result?.query && result?.state !== 'done'" class="absolute inset-x-0 top-0 p-3 text-xs text-muted-foreground">
        {{ result?.state === "running" ? "Converting" : "Waiting" }}
      </p>
    </div>
  </div>
</template>
