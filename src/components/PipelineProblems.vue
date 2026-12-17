<script lang="ts" setup>
import { computed, ref } from "vue";
import { refDebounced } from "@vueuse/core";
import { CircleAlert, TriangleAlert, CircleCheck, ChevronDown } from "lucide-vue-next";
import { validatePipeline } from "@/lib/sigma/validatePipeline";

/**
 * Problems in a pipeline file: what pySigma would reject (errors) and what
 * the sample-data evaluator cannot run (warnings). Click one to jump to it.
 */
const props = defineProps<{ content: string }>();
const emit = defineEmits<{ goToLine: [line: number] }>();

const debounced = refDebounced(computed(() => props.content), 300);
const problems = computed(() => validatePipeline(debounced.value ?? ""));
const errorCount = computed(() => problems.value.filter((p) => p.severity === "error").length);
const warningCount = computed(() => problems.value.length - errorCount.value);
const open = ref(true);
</script>

<template>
  <div class="shrink-0 border-t bg-muted/40 text-xs" data-test-id="pipeline-problems">
    <button
      class="flex w-full items-center gap-3 px-3 py-1 text-left hover:bg-muted"
      :disabled="problems.length === 0"
      @click="open = !open"
    >
      <span v-if="problems.length === 0" class="flex items-center gap-1 text-muted-foreground">
        <CircleCheck class="size-3.5 text-green-600 dark:text-green-500" /> Pipeline looks valid
      </span>
      <template v-else>
        <span v-if="errorCount" class="flex items-center gap-1 text-red-700 dark:text-red-400">
          <CircleAlert class="size-3.5" /> {{ errorCount }} error{{ errorCount === 1 ? "" : "s" }}
        </span>
        <span v-if="warningCount" class="flex items-center gap-1 text-amber-700 dark:text-amber-400">
          <TriangleAlert class="size-3.5" /> {{ warningCount }} warning{{ warningCount === 1 ? "" : "s" }}
        </span>
        <ChevronDown class="ml-auto size-3.5 transition-transform" :class="open ? '' : '-rotate-90'" />
      </template>
    </button>
    <ul v-if="open && problems.length" class="max-h-32 overflow-y-auto pb-1">
      <li v-for="(problem, i) in problems" :key="i">
        <button
          class="flex w-full items-start gap-2 px-3 py-0.5 text-left hover:bg-muted"
          :data-severity="problem.severity"
          @click="emit('goToLine', problem.line)"
        >
          <CircleAlert v-if="problem.severity === 'error'" class="mt-0.5 size-3.5 shrink-0 text-red-700 dark:text-red-400" />
          <TriangleAlert v-else class="mt-0.5 size-3.5 shrink-0 text-amber-700 dark:text-amber-400" />
          <span class="text-muted-foreground tabular-nums shrink-0">Ln {{ problem.line }}</span>
          <span>{{ problem.message }}</span>
        </button>
      </li>
    </ul>
  </div>
</template>
