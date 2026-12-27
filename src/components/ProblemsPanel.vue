<script setup lang="ts">
/**
 * Every problem in the workspace's files, which in a folder workspace is the
 * whole folder. A click goes to the line. The status bar shows the count.
 */
import { computed, ref } from "vue";
import { useVirtualizer } from "@tanstack/vue-virtual";
import { CircleAlert, Download, TriangleAlert } from "lucide-vue-next";
import { PhWarningCircle } from "@phosphor-icons/vue";
import Pane from "@/components/workbench/Pane.vue";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import { injectProblems } from "@/composables/useProblems";
import { setPane } from "@/composables/useWorkbench";
import { download } from "@/lib/bulkExport";
import type { Problem } from "@/lib/problems/check";
import { problemsJson, problemsSarif } from "@/lib/problems/export";

const { problems, checked, goTo } = injectProblems();

const errors = computed(() => problems.value.filter((p) => p.severity === "error").length);
const warnings = computed(() => problems.value.length - errors.value);
const count = (n: number, word: string) => `${n.toLocaleString("en")} ${word}${n === 1 ? "" : "s"}`;

const query = ref("");
const shown = computed(() => {
  const words = query.value.toLowerCase().split(/\s+/).filter(Boolean);
  if (!words.length) return problems.value;
  return problems.value.filter((p) => {
    const text = `${p.path} ${p.severity} ${p.code} ${p.message}`.toLowerCase();
    return words.every((w) => text.includes(w));
  });
});

type Row = { id: string; path: string; count: number } | { id: string; problem: Problem };
/** A heading for each file, then its problems. Files with errors come first. */
const rows = computed<Row[]>(() => {
  const groups = new Map<string, Problem[]>();
  for (const p of shown.value) groups.set(p.key, [...(groups.get(p.key) ?? []), p]);
  const broken = (list: Problem[]) => list.some((p) => p.severity === "error");
  return [...groups]
    .sort((a, b) => Number(broken(b[1])) - Number(broken(a[1])))
    .flatMap(([key, list]) => [{ id: key, path: list[0].path, count: list.length }, ...list.map((problem, i) => ({ id: `${key}#${i}`, problem }))]);
});

const scroller = ref<HTMLElement | null>(null);
const virtual = useVirtualizer(
  computed(() => ({
    count: rows.value.length,
    getScrollElement: () => scroller.value,
    estimateSize: () => 24,
    overscan: 10,
    getItemKey: (i) => rows.value[i].id,
  })),
);
const measure = (el: unknown) => el && virtual.value.measureElement(el as HTMLElement);

function save(kind: "json" | "sarif") {
  if (kind === "json") download(problemsJson(problems.value, checked.value ?? 0), "problems.json", "application/json");
  else download(problemsSarif(problems.value), "problems.sarif", "application/sarif+json");
}
</script>

<template>
  <Pane id="problems" title="Problems" :icon="PhWarningCircle" can-maximise closable data-test-id="problems" @close="setPane('problems', false)">
    <template #bar>
      <span v-if="checked" class="truncate tabular-nums">
        <template v-if="!problems.length">None in {{ count(checked, "file") }}</template>
        <template v-else>{{ count(errors, "error") }}, {{ count(warnings, "warning") }} in {{ count(checked, "file") }}</template>
      </span>
    </template>
    <template #actions>
      <template v-if="problems.length">
        <input
          v-model="query"
          type="search"
          placeholder="Filter by file, message or check"
          aria-label="Filter problems"
          class="mr-1 h-5 pointer-coarse:h-8 w-56 min-w-0 shrink rounded-sm border bg-background px-1.5 text-base text-foreground outline-none placeholder:text-muted-foreground focus:border-ring max-md:w-28 sm:text-xs"
        />
        <DropdownMenu>
          <DropdownMenuTrigger as-child>
            <button type="button" class="pane-button" title="Export" aria-label="Export problems"><Download /></button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end">
            <DropdownMenuItem @click="save('json')">All problems as JSON</DropdownMenuItem>
            <DropdownMenuItem @click="save('sarif')">All problems as SARIF, for code scanning</DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </template>
    </template>

    <div ref="scroller" class="min-h-0 flex-1 overflow-y-auto text-xs pointer-coarse:text-[13px]">
      <p v-if="checked && !problems.length" class="px-3 py-2 text-muted-foreground">The files pass every check.</p>
      <p v-else-if="problems.length && !rows.length" class="px-3 py-2 text-muted-foreground">These words match nothing in the list.</p>
      <ul class="relative" :style="{ height: `${virtual.getTotalSize()}px` }">
        <li
          v-for="{ at, row } in virtual.getVirtualItems().flatMap((at) => (rows[at.index] ? [{ at, row: rows[at.index] }] : []))"
          :key="row.id"
          :ref="measure"
          :data-index="at.index"
          class="absolute inset-x-0 top-0"
          :style="{ transform: `translateY(${at.start}px)` }"
        >
          <p v-if="'path' in row" class="flex items-baseline gap-2 px-3 pb-0.5 pt-1.5">
            <span class="min-w-0 break-all font-medium">{{ row.path }}</span>
            <span class="tabular-nums text-muted-foreground">{{ row.count }}</span>
          </p>
          <button
            v-else
            type="button"
            class="flex w-full items-start gap-2 py-0.5 pointer-coarse:py-2.5 pl-3 pr-3 text-left hover:bg-muted/50"
            :data-code="row.problem.code"
            @click="goTo(row.problem)"
          >
            <CircleAlert v-if="row.problem.severity === 'error'" class="mt-0.5 size-3.5 shrink-0 text-red-700 dark:text-red-400" aria-label="Error" />
            <TriangleAlert v-else class="mt-0.5 size-3.5 shrink-0 text-amber-700 dark:text-amber-400" aria-label="Warning" />
            <span class="w-10 shrink-0 tabular-nums text-muted-foreground">Ln {{ row.problem.line }}</span>
            <span class="min-w-0 break-words">{{ row.problem.message }}</span>
          </button>
        </li>
      </ul>
    </div>
  </Pane>
</template>
