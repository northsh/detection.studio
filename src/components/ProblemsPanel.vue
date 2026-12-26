<script setup lang="ts">
/**
 * Every problem in the workspace's files, under the editor: a count that is
 * always there, and a list that opens. In a folder workspace that is the whole
 * folder. A click goes to the line.
 */
import { computed, ref } from "vue";
import { useVirtualizer } from "@tanstack/vue-virtual";
import { ChevronUp, CircleAlert, Download, TriangleAlert } from "lucide-vue-next";
import { Button } from "@/components/ui/button";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import { problemsOpen as open, useProblems } from "@/composables/useProblems";
import { download } from "@/lib/bulkExport";
import type { Problem } from "@/lib/problems/check";
import { problemsJson, problemsSarif } from "@/lib/problems/export";

const { problems, checked, goTo } = useProblems();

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
  <!-- A phone has no room for a bar that is always there: the palette opens the list -->
  <section class="mt-1 shrink-0 rounded-lg border text-xs" :class="!open && 'hidden sm:block'" aria-label="Problems" data-test-id="problems">
    <div class="flex h-7 items-center gap-2 pr-1">
      <button
        type="button"
        class="flex h-full shrink-0 items-center gap-3 rounded-lg px-3 text-left hover:bg-muted/50"
        :aria-expanded="open"
        @click="open = !open"
      >
        <ChevronUp class="size-3.5 shrink-0 text-muted-foreground" :class="open && 'rotate-180'" />
        <span v-if="!checked" class="text-muted-foreground">Problems</span>
        <span v-else-if="!problems.length" class="truncate text-muted-foreground">No problems in {{ count(checked, "file") }}</span>
        <template v-else>
          <span v-if="errors" class="flex shrink-0 items-center gap-1 text-red-700 dark:text-red-400">
            <CircleAlert class="size-3.5" />{{ count(errors, "error") }}
          </span>
          <span v-if="warnings" class="flex shrink-0 items-center gap-1 text-amber-700 dark:text-amber-400">
            <TriangleAlert class="size-3.5" />{{ count(warnings, "warning") }}
          </span>
          <span class="hidden truncate text-muted-foreground sm:inline">in {{ count(checked, "file") }} checked</span>
        </template>
      </button>
      <template v-if="open && problems.length">
        <input
          v-model="query"
          type="search"
          placeholder="Filter by file, message or check"
          aria-label="Filter problems"
          class="ml-auto h-6 min-w-0 max-w-64 flex-1 rounded-md border bg-transparent px-2 text-base outline-none placeholder:text-muted-foreground focus:border-ring sm:text-xs"
        />
        <DropdownMenu>
          <DropdownMenuTrigger as-child>
            <Button size="sm" variant="ghost" class="h-6 shrink-0 gap-1.5 px-2 text-xs"><Download class="size-3.5" />Export</Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end">
            <DropdownMenuItem @click="save('json')">All problems as JSON</DropdownMenuItem>
            <DropdownMenuItem @click="save('sarif')">All problems as SARIF, for code scanning</DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </template>
    </div>

    <div v-if="open && problems.length" ref="scroller" class="h-44 overflow-y-auto border-t">
      <p v-if="!rows.length" class="px-3 py-2 text-muted-foreground">These words match nothing in the list.</p>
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
            class="flex w-full items-start gap-2 py-0.5 pl-3 pr-3 text-left hover:bg-muted/50"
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
  </section>
</template>
