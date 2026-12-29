<script lang="ts" setup>
/**
 * SigmaHQ's rules, Labs' own and other publishers' as a tree: groups that open and close, one line a rule. The
 * arrow keys walk it as they do in a file explorer. A search lists the best
 * matches first, with each rule's log source under its title.
 */
import { computed, onMounted, ref, watch } from "vue";
import { useMediaQuery } from "@vueuse/core";
import { useRoute, useRouter } from "vue-router";
import { defaultRangeExtractor, useVirtualizer } from "@tanstack/vue-virtual";
import { ChevronRight, X } from "lucide-vue-next";
import {
  PhArrowsInLineVertical,
  PhArrowsOutLineVertical,
  PhFlask,
  PhFunnel,
  PhListMagnifyingGlass,
  PhMagnifyingGlass,
  PhMonitorPlay,
} from "@phosphor-icons/vue";
import { Button } from "@/components/ui/button";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import RuleGroupIcon from "@/components/sigma/RuleGroupIcon.vue";
import LevelMark from "@/components/workbench/LevelMark.vue";
import Pane from "@/components/workbench/Pane.vue";
import { PUBLISHERS, SIGMAHQ_DIRS, publisher } from "@/lib/ruleSources";
import { LEVELS } from "@/lib/ruleLevels";
import {
  allKeys,
  buildTree,
  facetCounts,
  filterRules,
  noFilters,
  pathTo,
  productName,
  sourceName,
  treeRows,
  type GroupBy,
  type RuleFilters,
  type SortBy,
  type TreeRow,
} from "@/lib/ruleTree";
import { useSigmaRulesStore, type SigmaRule } from "@/stores/SigmaBrowserStore";

const props = defineProps<{ initialRuleId?: string | null }>();
// Fired whenever a rule is chosen, by a tap or from the ?ruleId= link, so the
// page can reveal the details (the mobile layout shows them in a drawer).
const emit = defineEmits<{ "rule-selected": [rule: SigmaRule] }>();

const router = useRouter();
const route = useRoute();
const store = useSigmaRulesStore();

// ── What is listed ──────────────────────────────────────────────
const GROUPS: { id: GroupBy; label: string }[] = [
  { id: "logsource", label: "Log source" },
  { id: "tactic", label: "Tactic" },
  { id: "level", label: "Severity" },
  { id: "changed", label: "Last change" },
];
const SORTS: { id: SortBy; label: string }[] = [
  { id: "title", label: "Title" },
  { id: "level", label: "Severity" },
  { id: "changed", label: "Last change" },
];
const KEY = "rule-browser";
const saved = (() => {
  try {
    return JSON.parse(localStorage.getItem(KEY) ?? "{}");
  } catch {
    return {};
  }
})();
const groupBy = ref<GroupBy>(GROUPS.some((g) => g.id === saved.groupBy) ? saved.groupBy : "logsource");
const sortBy = ref<SortBy>(SORTS.some((s) => s.id === saved.sortBy) ? saved.sortBy : "title");
const open = ref(new Set<string>(Array.isArray(saved.open) ? saved.open : []));
watch([groupBy, sortBy, open], () => {
  try {
    localStorage.setItem(KEY, JSON.stringify({ groupBy: groupBy.value, sortBy: sortBy.value, open: [...open.value] }));
  } catch {
    // Not remembered, that is all
  }
});

const filters = ref<RuleFilters>(noFilters());
const query = ref("");
/** The search whose results are listed, a moment behind the box */
const searched = computed(() => store.searchQuery.trim());
const found = computed(() => filterRules(store.filteredRules, filters.value));
const facets = computed(() => facetCounts(store.filteredRules, filters.value));
const statuses = computed(() =>
  ["stable", "test", "experimental", "deprecated", "unsupported"].filter((s) => facets.value.status[s] || filters.value.status.includes(s)),
);
const active = computed(() => {
  const f = filters.value;
  return [
    ...f.source.map((v) => ({ key: v, label: v, off: () => toggle("source", v) })),
    ...f.purpose.map((v) => ({ key: v, label: v, off: () => toggle("purpose", v) })),
    ...f.level.map((v) => ({ key: v, label: v, off: () => toggle("level", v) })),
    ...f.status.map((v) => ({ key: v, label: v, off: () => toggle("status", v) })),
    ...(f.tested ? [{ key: "tested", label: "With test events", off: () => (f.tested = false) }] : []),
    ...(f.log.length ? [{ key: "log", label: `Logs in your data (${f.log.length})`, off: () => (f.log = []) }] : []),
    ...(f.recorded ? [{ key: "recorded", label: "With a recording", off: () => (f.recorded = false) }] : []),
  ];
});
function toggle(facet: "source" | "purpose" | "level" | "status", value: string) {
  const list = filters.value[facet];
  filters.value = { ...filters.value, [facet]: list.includes(value) ? list.filter((v) => v !== value) : [...list, value] };
}

const tree = computed(() => (searched.value ? [] : buildTree(found.value, groupBy.value, sortBy.value)));
const rows = computed<TreeRow[]>(() => (searched.value ? found.value.map((rule) => ({ key: rule.path, depth: 0, rule })) : treeRows(tree.value, open.value)));

function setOpen(key: string, value: boolean) {
  const next = new Set(open.value);
  if (value) next.add(key);
  else next.delete(key);
  open.value = next;
}
const openAll = () => (open.value = new Set(allKeys(tree.value)));
const closeAll = () => (open.value = new Set());

// ── The list ────────────────────────────────────────────────────
const scroller = ref<HTMLElement | null>(null);
const stuck = ref(-1);
// A finger needs taller rows than a pointer
const touch = useMediaQuery("(pointer: coarse)");
const rowHeight = computed(() => (searched.value ? 40 : 26) + (touch.value ? 14 : 0));
const virtual = useVirtualizer(
  computed(() => ({
    count: rows.value.length,
    getScrollElement: () => scroller.value,
    estimateSize: () => rowHeight.value,
    getItemKey: (i: number) => rows.value[i]?.key ?? i,
    overscan: 12,
    // The outermost group of the rows on top stays in view
    rangeExtractor: (range: { startIndex: number; endIndex: number; overscan: number; count: number }) => {
      let at = range.startIndex;
      while (at > 0 && !("group" in (rows.value[at] ?? {}) && rows.value[at].depth === 0)) at--;
      const group = rows.value[at];
      stuck.value = group && "group" in group && group.open ? at : -1;
      const shown = defaultRangeExtractor(range);
      return stuck.value >= 0 && !shown.includes(stuck.value) ? [stuck.value, ...shown] : shown;
    },
  })),
);
watch(rowHeight, () => {
  virtual.value.measure();
  scroller.value?.scrollTo({ top: 0 });
});
watch([filters, groupBy, sortBy], () => scroller.value?.scrollTo({ top: 0 }));

const items = computed(() => virtual.value.getVirtualItems().flatMap((at) => (rows.value[at.index] ? [{ at, row: rows.value[at.index] }] : [])));

// ── Choosing and moving ─────────────────────────────────────────
/** The row the keys are on */
const cursor = ref("");
const at = computed(() => rows.value.findIndex((r) => r.key === cursor.value));
const isChosen = (rule: SigmaRule) => store.currentRule?.path === rule.path;
const rowId = (key: string) => `rule-${key.replace(/[^\w-]/g, "_")}`;

function choose(rule: SigmaRule) {
  store.setCurrentRule(rule);
  emit("rule-selected", rule);
  router.replace({ query: { ...route.query, ruleId: rule.id || rule.path } });
}
function press(row: TreeRow) {
  cursor.value = row.key;
  if ("group" in row) setOpen(row.group.key, !row.open);
  else choose(row.rule);
}
let preview: ReturnType<typeof setTimeout> | undefined;
function moveTo(index: number) {
  const row = rows.value[Math.max(0, Math.min(rows.value.length - 1, index))];
  if (!row) return;
  cursor.value = row.key;
  virtual.value.scrollToIndex(rows.value.indexOf(row));
  clearTimeout(preview);
  // Rules passed on the way are not downloaded. A phone's drawer opens on Enter alone
  if ("rule" in row && window.matchMedia("(min-width: 768px)").matches) preview = setTimeout(() => choose(row.rule), 160);
}
function onKey(e: KeyboardEvent) {
  const row = rows.value[at.value];
  const page = Math.floor((scroller.value?.clientHeight ?? 300) / rowHeight.value) - 1;
  const step: Record<string, number> = { ArrowDown: 1, ArrowUp: -1, PageDown: page, PageUp: -page };
  if (e.key in step) moveTo(at.value + step[e.key]);
  else if (e.key === "Home") moveTo(0);
  else if (e.key === "End") moveTo(rows.value.length - 1);
  else if (e.key === "Enter" || e.key === " ") {
    if (!row) return;
    press(row);
  } else if (e.key === "ArrowRight" && row && "group" in row) {
    if (row.open) moveTo(at.value + 1);
    else setOpen(row.group.key, true);
  } else if (e.key === "ArrowLeft" && row) {
    if ("group" in row && row.open) setOpen(row.group.key, false);
    else {
      // To the group this row is in
      for (let i = at.value - 1; i >= 0; i--) if (rows.value[i].depth < row.depth) return (e.preventDefault(), moveTo(i));
    }
  } else return;
  e.preventDefault();
}
function toList(e: KeyboardEvent) {
  e.preventDefault();
  scroller.value?.focus();
  moveTo(Math.max(0, at.value));
}

// ── Search ──────────────────────────────────────────────────────
let timer: ReturnType<typeof setTimeout> | undefined;
watch(query, (text) => {
  clearTimeout(timer);
  timer = setTimeout(() => store.searchRules(text), text ? 250 : 0);
});

/** Opens the groups around a rule, so that the list shows where it sits */
function show(rule: SigmaRule) {
  const path = pathTo(tree.value, rule);
  if (!path.length) return;
  open.value = new Set([...open.value, ...path]);
  cursor.value = `${path[path.length - 1]}:${rule.path}`;
  requestAnimationFrame(() => at.value >= 0 && virtual.value.scrollToIndex(at.value, { align: "center" }));
}
const byId = (id: string) => store.rules.find((r) => r.id === id || r.path === id);
onMounted(async () => {
  query.value = store.searchQuery;
  const { log } = route.query;
  if (typeof log === "string") filters.value.log = log.split(",").filter((key) => /^[a-z]+\/[\w-]+$/.test(key));
  await store.fetchRules();
  const wanted = props.initialRuleId || route.query.ruleId;
  const rule = typeof wanted === "string" ? byId(wanted) : undefined;
  if (!rule) {
    // Closed groups alone say little to a first visitor
    if (!open.value.size && tree.value[0]) setOpen(tree.value[0].key, true);
    return;
  }
  emit("rule-selected", rule);
  show(rule);
  await store.setCurrentRule(rule);
});
// A link from another rule moves the list too
watch(
  () => store.currentRule,
  (rule) => {
    const row = rows.value[at.value];
    if (rule && !(row && "rule" in row && row.rule.path === rule.path)) show(rule);
  },
);
const count = (n: number) => n.toLocaleString("en");
</script>

<template>
  <Pane id="rules" title="Rules" :icon="PhListMagnifyingGlass">
    <template #bar>
      <span class="truncate tabular-nums" data-test-id="rule-count">
        <template v-if="store.rules.length">{{
          found.length === store.rules.length ? count(found.length) : `${count(found.length)} of ${count(store.rules.length)}`
        }}</template>
      </span>
    </template>
    <template #actions>
      <template v-if="!searched">
        <button type="button" class="pane-button" title="Open every group" aria-label="Open every group" @click="openAll"><PhArrowsOutLineVertical /></button>
        <button type="button" class="pane-button" title="Close every group" aria-label="Close every group" @click="closeAll"><PhArrowsInLineVertical /></button>
      </template>
    </template>

    <div class="shrink-0 border-b text-xs">
      <div class="relative flex items-center border-b">
        <PhMagnifyingGlass class="pointer-events-none absolute left-2.5 size-3.5 text-muted-foreground" />
        <input
          v-model="query"
          type="text"
          placeholder="Search across rules..."
          class="h-8 pointer-coarse:h-10 w-full bg-transparent pr-8 pl-8 text-base outline-none placeholder:text-muted-foreground focus:bg-muted/40 md:text-xs"
          @keydown.down="toList"
          @keydown.esc="query = ''"
        />
        <button v-if="query" type="button" class="pane-button absolute right-1" aria-label="Clear the search" @click="query = ''"><X /></button>
      </div>
      <div class="flex h-8 pointer-coarse:h-10 items-center gap-1 pr-1 pl-2 text-muted-foreground">
        <span v-if="searched" class="truncate">Best matches first</span>
        <template v-else>
          <Select
            v-for="s in [
              { name: 'Group', value: groupBy, all: GROUPS },
              { name: 'Sort', value: sortBy, all: SORTS },
            ]"
            :key="s.name"
            :model-value="s.value"
            @update:model-value="s.name === 'Group' ? (groupBy = $event as GroupBy) : (sortBy = $event as SortBy)"
          >
            <SelectTrigger
              class="h-6! pointer-coarse:h-9! min-w-0 gap-1 border-0 bg-transparent px-1 py-0 text-xs shadow-none hover:text-foreground dark:bg-transparent"
              :aria-label="`${s.name} by`"
            >
              <span class="truncate"
                >{{ s.name }}: <span class="text-foreground"><SelectValue /></span
              ></span>
            </SelectTrigger>
            <SelectContent
              ><SelectItem v-for="o in s.all" :key="o.id" :value="o.id" class="text-xs">{{ o.label }}</SelectItem></SelectContent
            >
          </Select>
        </template>
        <Popover>
          <PopoverTrigger as-child>
            <button type="button" class="pane-button ml-auto px-1.5!" :class="active.length > 0 && 'text-foreground!'" data-test-id="rule-filters">
              <PhFunnel :weight="active.length ? 'fill' : 'regular'" />Filter
            </button>
          </PopoverTrigger>
          <PopoverContent align="end" class="max-h-(--reka-popover-content-available-height) w-64 overflow-y-auto p-0 text-xs">
            <fieldset
              v-for="facet in [
                { id: 'source', name: 'Published by', values: PUBLISHERS },
                { id: 'purpose', name: 'Purpose', values: Object.values(SIGMAHQ_DIRS) },
                { id: 'level', name: 'Severity', values: [...LEVELS].reverse() },
                { id: 'status', name: 'Status', values: statuses },
              ] as const"
              :key="facet.id"
              class="border-b p-2"
            >
              <legend class="float-left mb-1 w-full px-1 font-semibold">{{ facet.name }}</legend>
              <label v-for="v in facet.values" :key="v" class="clear-both flex h-6 items-center gap-2 rounded-sm px-1 hover:bg-muted">
                <input type="checkbox" class="accent-primary" :checked="(filters[facet.id] as string[]).includes(v)" @change="toggle(facet.id, v)" />
                <LevelMark v-if="facet.id === 'level'" :level="v" aria-hidden="true" />
                <span :class="(facet.id === 'level' || facet.id === 'status') && 'capitalize'">{{ v }}</span>
                <span class="ml-auto tabular-nums text-muted-foreground">{{ count(facets[facet.id][v] ?? 0) }}</span>
              </label>
            </fieldset>
            <div class="p-2">
              <label class="flex h-6 items-center gap-2 rounded-sm px-1 hover:bg-muted">
                <input v-model="filters.tested" type="checkbox" class="accent-primary" /><PhFlask class="size-3.5 text-muted-foreground" />With test events
                <span class="ml-auto tabular-nums text-muted-foreground">{{ count(facets.tested) }}</span>
              </label>
              <label class="flex h-6 items-center gap-2 rounded-sm px-1 hover:bg-muted">
                <input v-model="filters.recorded" type="checkbox" class="accent-primary" /><PhMonitorPlay class="size-3.5 text-muted-foreground" />With an
                attack recording
                <span class="ml-auto tabular-nums text-muted-foreground">{{ count(facets.recorded) }}</span>
              </label>
            </div>
          </PopoverContent>
        </Popover>
      </div>
      <div v-if="active.length" class="flex flex-wrap items-center gap-x-1 border-t px-1.5 py-1">
        <button
          v-for="f in active"
          :key="f.key"
          type="button"
          class="pane-button text-foreground! first-letter:uppercase"
          :aria-label="`Remove the filter ${f.label}`"
          @click="f.off()"
        >
          {{ f.label }}<X class="size-3!" />
        </button>
        <button type="button" class="pane-button ml-auto" @click="filters = noFilters()">Clear</button>
      </div>
    </div>

    <div v-if="store.error" class="m-auto max-w-xs p-4 text-center text-sm">
      <p class="font-medium">The rules did not load</p>
      <p class="mt-1 text-muted-foreground">{{ store.error }}</p>
      <Button class="mt-3" size="sm" @click="store.fetchRules(true)">Try again</Button>
    </div>
    <p v-else-if="!store.rules.length" class="p-3 text-xs text-muted-foreground">Loading the rules</p>
    <p v-else-if="!rows.length" class="p-3 text-xs text-muted-foreground">
      The {{ searched ? "search" : "filters" }} left nothing to list.<template v-if="searched && active.length">
        Some matches may be hidden by the filters.</template
      >
    </p>
    <div
      v-else
      ref="scroller"
      class="min-h-0 flex-1 overflow-y-auto text-xs outline-none pointer-coarse:text-sm"
      role="tree"
      aria-label="Sigma rules"
      tabindex="0"
      :aria-activedescendant="at >= 0 ? rowId(cursor) : undefined"
      @keydown="onKey"
    >
      <div class="relative w-full" :style="{ height: `${virtual.getTotalSize()}px` }">
        <div
          v-for="{ at: item, row } in items"
          :id="rowId(row.key)"
          :key="row.key"
          role="treeitem"
          :aria-level="row.depth + 1"
          :aria-expanded="'group' in row ? row.open : undefined"
          :aria-selected="'rule' in row ? isChosen(row.rule) : undefined"
          :data-test-id="'rule' in row ? 'rule-item' : 'rule-group'"
          class="inset-x-0 top-0 flex w-full cursor-default items-center gap-1.5 pr-2 select-none"
          :class="[
            item.index === stuck ? 'sticky z-10 bg-(--pane-bar) shadow-[0_1px_0_var(--border)]' : 'absolute',
            'rule' in row && isChosen(row.rule) ? 'bg-primary/15' : item.index === stuck ? '' : 'hover:bg-muted/70',
            row.key === cursor && 'outline-1 -outline-offset-1 outline-primary/50',
          ]"
          :style="{
            height: `${item.size}px`,
            paddingLeft: `${6 + row.depth * 14}px`,
            transform: item.index === stuck ? undefined : `translateY(${item.start}px)`,
          }"
          @click="press(row)"
        >
          <template v-if="'group' in row">
            <ChevronRight class="size-3 shrink-0 text-muted-foreground transition-transform duration-150" :class="row.open && 'rotate-90'" />
            <RuleGroupIcon :icon="row.group.icon" />
            <span class="truncate" :class="row.depth === 0 && 'font-semibold'">{{ row.group.label }}</span>
            <span class="ml-auto shrink-0 pl-2 tabular-nums text-muted-foreground">{{ count(row.group.count) }}</span>
          </template>
          <template v-else>
            <LevelMark :level="row.rule.level" class="ml-4.5" :class="searched && 'ml-1!'" />
            <span class="min-w-0 flex-1" :title="row.rule.title">
              <span class="block truncate">{{ row.rule.title }}</span>
              <span v-if="searched" class="block truncate text-muted-foreground"
                >{{ productName(row.rule.logsource?.product) }}, {{ sourceName(row.rule) }}</span
              >
            </span>
            <span v-if="row.rule.source" class="shrink-0 text-[11px] text-muted-foreground">{{ publisher(row.rule) }}</span>
            <PhFlask v-if="row.rule.regression_tests_path" class="size-3.5 shrink-0 text-muted-foreground" aria-label="With test events" />
            <PhMonitorPlay v-if="row.rule.labs" class="size-3.5 shrink-0 text-muted-foreground" aria-label="With an attack recording" />
          </template>
        </div>
      </div>
    </div>
  </Pane>
</template>
