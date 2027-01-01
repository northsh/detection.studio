<script lang="ts" setup>
/**
 * The sample events as a table: the ones the rule matched or all of them,
 * with a text filter, a choice of columns and one event's fields beside it.
 */
import { computed, ref, watch } from "vue";
import { useClipboard, useDebounceFn, useEventListener } from "@vueuse/core";
import { Check, Columns3, Copy, Search, X } from "lucide-vue-next";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { ContextMenu, ContextMenuContent, ContextMenuItem, ContextMenuLabel, ContextMenuSeparator, ContextMenuTrigger } from "@/components/ui/context-menu";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import {
  DropdownMenu,
  DropdownMenuCheckboxItem,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import type { Expectation, WrongEvent } from "@/lib/docsExamples";
import type { RsigmaMatchedEvent } from "@/lib/rsigma-wasm/rsigmaEvaluator";
import { cellText, pickColumns, type FieldStat, type SampleEvent } from "@/lib/sampleData";
import { MODIFIERS, conditionFromRange, detectionKey, selectionYaml, type Condition, type Modifier, type Value } from "@/lib/sigmaEdit";

const props = defineProps<{
  /** Every event, or null when the data could not be read as rows (then only the matches are listed). */
  events: SampleEvent[] | null;
  /** The table holds the first events of a larger file. */
  truncated: boolean;
  matches: RsigmaMatchedEvent[];
  ruleFields: string[];
  stats: FieldStat[];
  expectations: Expectation[] | null;
  wrong: WrongEvent[];
  searching: boolean;
  /** A rule is open, so conditions can be added to it or excluded from it. */
  hasRule: boolean;
}>();

const emit = defineEmits<{
  /** Conditions built from an event: add them to the rule, exclude them with a filter file, or start a rule from them. */
  craft: [action: "require" | "exclude" | "new", conditions: Condition[]];
}>();

interface Row {
  /** Position in the data, from 0. */
  index: number;
  event: SampleEvent;
  match?: RsigmaMatchedEvent;
}

const PAGE = 100;

const matchByIndex = computed(() => new Map(props.matches.map((m) => [m.index, m])));
const wrongByIndex = computed(() => new Map(props.wrong.map((w) => [w.index, w])));

// Every event, unless the data could not be read as rows. A choice made by hand stays.
const chosenMode = ref<"matched" | "all" | null>(null);
const mode = computed<"matched" | "all">({
  get: () => (!props.events ? "matched" : (chosenMode.value ?? "all")),
  set: (value) => (chosenMode.value = value),
});

const allRows = computed<Row[]>(() => {
  if (mode.value === "all" && props.events) return props.events.map((event, index) => ({ index, event, match: matchByIndex.value.get(index) }));
  return props.matches.map((m) => ({ index: m.index, event: m.event as SampleEvent, match: m }));
});

const filter = ref("");
const haystacks = new WeakMap<SampleEvent, string>();
function haystack(event: SampleEvent): string {
  let text = haystacks.get(event);
  // Values as the table shows them: JSON would double every backslash of a Windows path
  if (text === undefined) haystacks.set(event, (text = Object.values(event).map(cellText).join("\n").toLowerCase()));
  return text;
}
const rows = computed(() => {
  const needle = filter.value.trim().toLowerCase();
  return needle ? allRows.value.filter((r) => haystack(r.event).includes(needle)) : allRows.value;
});

const shown = ref(PAGE);
// A long recording starts a few events before the first match. Later edits of the rule leave the place alone.
const start = ref(0);
let placed = false;
function toFirstMatch() {
  if (placed || mode.value !== "all" || filter.value || !props.matches.length) return;
  placed = true;
  const first = props.matches.reduce((least, m) => Math.min(least, m.index), Infinity);
  start.value = rows.value.length > PAGE && first >= 20 ? first - 3 : 0;
}
watch([filter, mode, () => props.events], () => {
  shown.value = PAGE;
  start.value = 0;
  placed = false;
  toFirstMatch();
});
watch(() => props.matches, toFirstMatch, { immediate: true });
const visible = computed(() => rows.value.slice(start.value, start.value + shown.value));
function showEarlier() {
  const more = Math.min(PAGE, start.value);
  start.value -= more;
  shown.value += more;
}

// Columns: a starting set chosen from the data, until the reader picks their own
const chosenColumns = ref<string[] | null>(null);
const columns = computed(() => {
  const known = new Set(props.stats.map((s) => s.field));
  const mine = chosenColumns.value?.filter((c) => known.has(c));
  return mine?.length ? mine : pickColumns(props.stats, props.ruleFields);
});
function toggleColumn(field: string, on: boolean) {
  const next = on ? [...columns.value, field] : columns.value.filter((c) => c !== field);
  // Keep the data's own field order, whichever order they were ticked in
  chosenColumns.value = props.stats.map((s) => s.field).filter((f) => next.includes(f));
}

const matchedFields = (row: Row) => new Set(row.match?.matched_rules.flatMap((r) => r.matched_fields.map((f) => f.field)) ?? []);

// The selected event's fields, the ones the rule matched first
const selectedIndex = ref<number | null>(null);
const selected = computed(() => (selectedIndex.value === null ? undefined : rows.value.find((r) => r.index === selectedIndex.value)));
const detail = computed(() => {
  const row = selected.value;
  if (!row) return [];
  const hit = matchedFields(row);
  const entries = Object.entries(row.event).map(([field, value]) => ({
    field,
    value,
    text: cellText(value),
    hit: hit.has(field),
    // A nested object is not one value a rule can test
    pickable: value !== undefined && (value === null || typeof value !== "object"),
  }));
  return [...entries.filter((e) => e.hit), ...entries.filter((e) => !e.hit)];
});
const { copy, copied } = useClipboard();

// Conditions being built from the selected event, one per field: a ticked
// field tests its whole value, a highlighted part of a value tests that part.
const picks = ref<Condition[]>([]);
watch(selectedIndex, () => (picks.value = []));
const pickOf = (field: string) => picks.value.find((p) => p.field === field);
function setPick(condition: Condition | null, field = condition?.field) {
  picks.value = [...picks.value.filter((p) => p.field !== field), ...(condition ? [condition] : [])];
}
const asValue = (value: unknown): Value => (value === null || typeof value === "number" || typeof value === "boolean" ? value : cellText(value));

/** The highlighted text, when it lies inside one value of the open event. */
function readHighlight() {
  const selection = window.getSelection();
  if (!selection || selection.isCollapsed || !selection.rangeCount) return;
  const range = selection.getRangeAt(0);
  const start = range.startContainer instanceof Element ? range.startContainer : range.startContainer.parentElement;
  const cell = start?.closest<HTMLElement>("[data-value-field]");
  if (!cell || !cell.contains(range.endContainer)) return;
  const entry = detail.value.find((e) => e.field === cell.dataset.valueField);
  if (!entry?.pickable) return;
  const before = document.createRange();
  before.selectNodeContents(cell);
  before.setEnd(range.startContainer, range.startOffset);
  const from = before.toString().length;
  const length = range.toString().length;
  if (!length) return;
  const condition = conditionFromRange(entry.field, entry.text, from, from + length);
  // The whole of a number stays a number
  setPick(condition.modifier === "equals" ? { ...condition, value: asValue(entry.value) } : condition);
}
// selectionchange also covers a touch selection, which ends with no mouseup
useEventListener(typeof document === "undefined" ? null : document, "selectionchange", useDebounceFn(readHighlight, 200));

const pickText = (value: Value) => (value === null ? "null" : String(value));
function craft(action: "require" | "exclude" | "new", conditions = picks.value) {
  if (!conditions.length) return;
  emit("craft", action, conditions);
  if (conditions === picks.value) picks.value = [];
}
function showOnly(value: Value) {
  filter.value = pickText(value);
  mode.value = props.events ? "all" : "matched";
}

// The cell under a right click, for the table's menu
const menuCell = ref<{ field: string; value: unknown } | null>(null);
function openMenu(event: MouseEvent) {
  const cell = (event.target as HTMLElement).closest<HTMLElement>("td[data-field]");
  const row = cell ? rows.value.find((r) => r.index === Number(cell.dataset.row)) : undefined;
  menuCell.value = cell && row ? { field: cell.dataset.field!, value: row.event[cell.dataset.field!] } : null;
}
const menuCondition = computed<Condition | null>(() => {
  const cell = menuCell.value;
  if (!cell || cell.value === undefined || cell.value === "" || (cell.value !== null && typeof cell.value === "object")) return null;
  return { field: cell.field, modifier: "equals", value: asValue(cell.value) };
});

function move(by: number) {
  const list = visible.value;
  if (!list.length) return;
  const at = list.findIndex((r) => r.index === selectedIndex.value);
  selectedIndex.value = list[Math.min(list.length - 1, Math.max(0, at + by))].index;
}
</script>

<template>
  <div class="flex h-full min-h-0 min-w-0 flex-col">
    <!-- Toolbar -->
    <div class="flex h-9 shrink-0 items-center gap-2 border-b px-3">
      <Tabs v-model="mode">
        <TabsList class="h-7">
          <TabsTrigger value="matched" class="px-2 text-xs" data-test-id="data-mode-matched">
            Matched <span class="tabular-nums text-muted-foreground">{{ matches.length.toLocaleString() }}</span>
          </TabsTrigger>
          <TabsTrigger value="all" class="px-2 text-xs" :disabled="!events" data-test-id="data-mode-all">
            All <span v-if="events" class="tabular-nums text-muted-foreground">{{ events.length.toLocaleString() }}{{ truncated ? "+" : "" }}</span>
          </TabsTrigger>
        </TabsList>
      </Tabs>
      <div class="relative min-w-24 flex-1 sm:max-w-72">
        <Search class="absolute top-1/2 left-2 size-3.5 -translate-y-1/2 text-muted-foreground" />
        <Input v-model="filter" class="h-7 pr-7 pl-7 text-xs" placeholder="Filter" aria-label="Filter events" />
        <button v-if="filter" class="absolute top-1/2 right-2 -translate-y-1/2 text-muted-foreground hover:text-foreground" @click="filter = ''">
          <X class="size-3.5" /><span class="sr-only">Clear the filter</span>
        </button>
      </div>
      <span v-if="filter" class="shrink-0 text-xs text-muted-foreground tabular-nums">{{ rows.length.toLocaleString() }} shown</span>
      <DropdownMenu>
        <DropdownMenuTrigger as-child>
          <Button size="sm" variant="ghost" class="ml-auto h-7 shrink-0 gap-1.5 px-2 text-xs">
            <Columns3 class="size-3.5" /><span class="max-sm:sr-only">Columns</span>
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end" class="max-h-80 w-64 overflow-y-auto">
          <DropdownMenuLabel class="text-xs font-normal text-muted-foreground">{{ columns.length }} of {{ stats.length }} fields shown</DropdownMenuLabel>
          <DropdownMenuItem class="text-xs" :disabled="!chosenColumns" @select.prevent="chosenColumns = null">Reset to the suggested columns</DropdownMenuItem>
          <DropdownMenuSeparator />
          <DropdownMenuCheckboxItem
            v-for="s in stats"
            :key="s.field"
            class="font-mono text-xs"
            :model-value="columns.includes(s.field)"
            @update:model-value="toggleColumn(s.field, $event === true)"
            @select.prevent
          >
            <span class="truncate" :class="ruleFields.includes(s.field) ? 'font-semibold' : ''">{{ s.field }}</span>
          </DropdownMenuCheckboxItem>
        </DropdownMenuContent>
      </DropdownMenu>
    </div>

    <div class="relative flex min-h-0 min-w-0 flex-1">
      <!-- Table -->
      <ContextMenu>
        <ContextMenuTrigger as-child>
          <div
            class="min-h-0 min-w-0 flex-1 overflow-auto outline-none [&>[data-slot=table-container]]:overflow-visible"
            tabindex="0"
            data-test-id="data-events"
            @contextmenu.capture="openMenu"
            @keydown.down.prevent="move(1)"
            @keydown.up.prevent="move(-1)"
            @keydown.esc="selectedIndex = null"
          >
            <p v-if="start" class="flex items-center gap-3 px-3 py-2 text-xs text-muted-foreground">
              {{ start.toLocaleString() }} earlier events
              <Button size="sm" variant="outline" class="h-7 text-xs" @click="showEarlier">Show {{ Math.min(PAGE, start) }} earlier</Button>
            </p>
            <Table v-if="visible.length" class="text-[11px]">
              <TableHeader class="sticky top-0 z-10 bg-background shadow-[inset_0_-1px_0_var(--border)]">
                <TableRow class="border-0 hover:bg-transparent">
                  <TableHead class="h-7 w-px px-2 text-right text-[11px] font-normal text-muted-foreground">#</TableHead>
                  <TableHead v-if="expectations" class="h-7 px-2 text-[11px] font-normal text-muted-foreground">Expected</TableHead>
                  <TableHead
                    v-for="col in columns"
                    :key="col"
                    class="h-7 px-2 font-mono text-[11px]"
                    :class="ruleFields.includes(col) ? 'font-semibold text-foreground' : 'font-normal text-muted-foreground'"
                    :title="ruleFields.includes(col) ? 'The rule reads this field' : undefined"
                  >
                    {{ col }}
                  </TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                <TableRow
                  v-for="row in visible"
                  :key="row.index"
                  class="cursor-pointer"
                  :data-state="row.index === selectedIndex ? 'selected' : undefined"
                  @click="selectedIndex = selectedIndex === row.index ? null : row.index"
                >
                  <TableCell
                    class="border-l-2 px-2 py-1 text-right tabular-nums"
                    :class="row.match ? 'border-l-primary font-semibold text-primary' : 'border-l-transparent text-muted-foreground'"
                    :title="row.match ? `Matched by ${row.match.matched_rules.map((r) => r.rule_title).join(', ')}` : undefined"
                  >
                    {{ row.index + 1 }}
                  </TableCell>
                  <TableCell v-if="expectations" class="px-2 py-1" :title="expectations[row.index]?.note">
                    <span v-if="wrongByIndex.has(row.index)" class="font-medium text-destructive">
                      {{ wrongByIndex.get(row.index)!.verdict === "missed" ? "Missed" : "False positive" }}
                    </span>
                    <span v-else-if="expectations[row.index]?.expect !== undefined" class="text-muted-foreground">
                      {{ expectations[row.index].expect ? "Match" : "Ignore" }}
                    </span>
                  </TableCell>
                  <TableCell
                    v-for="col in columns"
                    :key="col"
                    class="max-w-80 truncate px-2 py-1 font-mono"
                    :class="row.match && matchedFields(row).has(col) ? 'font-semibold text-primary' : ''"
                    :data-field="col"
                    :data-row="row.index"
                  >
                    {{ cellText(row.event[col]) }}
                  </TableCell>
                </TableRow>
              </TableBody>
            </Table>

            <p v-if="rows.length > start + shown" class="flex items-center gap-3 px-3 py-2 text-xs text-muted-foreground">
              {{ (start + 1).toLocaleString() }} to {{ (start + shown).toLocaleString() }} of {{ rows.length.toLocaleString() }} events
              <Button size="sm" variant="outline" class="h-7 text-xs" @click="shown += PAGE"
                >Show {{ Math.min(PAGE, rows.length - start - shown) }} more</Button
              >
            </p>
            <p v-else-if="truncated && mode === 'all' && visible.length" class="px-3 py-2 text-xs text-muted-foreground">
              The table holds the first {{ events?.length.toLocaleString() }} events. The rule is evaluated against the whole file.
            </p>

            <!-- Empty states -->
            <div v-if="!visible.length" class="px-3 py-6 text-sm text-muted-foreground" data-test-id="data-empty">
              <template v-if="searching">Evaluating the rule against the events.</template>
              <template v-else-if="filter">
                The filter "{{ filter }}" hides every {{ mode === "matched" ? "matched event" : "event" }}.
                <Button variant="link" class="h-auto p-0 text-sm" @click="filter = ''">Clear it</Button>
              </template>
              <template v-else-if="mode === 'matched'">
                The rule matched 0 of these events.
                <Button v-if="events" variant="link" class="h-auto p-0 text-sm" @click="mode = 'all'">Show all {{ events.length.toLocaleString() }}</Button>
              </template>
              <template v-else>The data holds no events.</template>
            </div>
          </div>
        </ContextMenuTrigger>
        <ContextMenuContent v-if="menuCell" class="w-72" data-test-id="data-cell-menu">
          <ContextMenuLabel class="truncate font-mono text-xs font-normal text-muted-foreground">
            {{ menuCell.field }}: {{ cellText(menuCell.value) || "(empty)" }}
          </ContextMenuLabel>
          <ContextMenuSeparator />
          <ContextMenuItem class="text-xs" :disabled="!menuCondition || !hasRule" @select="craft('require', [menuCondition!])">
            Add to the rule
          </ContextMenuItem>
          <ContextMenuItem class="text-xs" :disabled="!menuCondition || !hasRule" @select="craft('exclude', [menuCondition!])">
            Exclude with a filter file
          </ContextMenuItem>
          <ContextMenuItem class="text-xs" :disabled="!menuCondition" @select="craft('new', [menuCondition!])">New rule from this value</ContextMenuItem>
          <ContextMenuSeparator />
          <ContextMenuItem class="text-xs" :disabled="!menuCondition" @select="showOnly(menuCondition!.value)"
            >Show only events with this value</ContextMenuItem
          >
          <ContextMenuItem class="text-xs" @select="copy(cellText(menuCell.value))">Copy the value</ContextMenuItem>
        </ContextMenuContent>
      </ContextMenu>

      <!-- One event's fields -->
      <aside
        v-if="selected"
        class="flex w-full min-w-0 shrink-0 flex-col overflow-hidden border-l bg-background max-md:absolute max-md:inset-0 max-md:z-20 md:w-[38%] md:max-w-md"
        data-test-id="data-event-detail"
      >
        <div class="flex h-9 shrink-0 items-center gap-2 border-b pr-1.5 pl-3 text-xs">
          <span class="font-medium">Event {{ selected.index + 1 }}</span>
          <span v-if="selected.match" class="min-w-0 truncate text-primary">{{ selected.match.matched_rules.map((r) => r.rule_title).join(", ") }}</span>
          <span v-else class="text-muted-foreground">Not matched</span>
          <Button size="sm" variant="ghost" class="ml-auto h-7 shrink-0 gap-1.5 px-2 text-xs" @click="copy(JSON.stringify(selected.event, null, 2))">
            <Check v-if="copied" class="size-3.5" /><Copy v-else class="size-3.5" />{{ copied ? "Copied" : "Copy JSON" }}
          </Button>
          <Button size="sm" variant="ghost" class="size-7 shrink-0 p-0" @click="selectedIndex = null"
            ><X class="size-3.5" /><span class="sr-only">Close</span></Button
          >
        </div>
        <div class="min-h-0 flex-1 overflow-auto">
          <p v-if="selected.match" class="border-b px-3 py-1.5 text-[11px] text-muted-foreground">
            Selections that matched:
            <span class="font-mono text-foreground">{{ [...new Set(selected.match.matched_rules.flatMap((r) => r.matched_selections))].join(", ") }}</span>
          </p>
          <p v-if="expectations?.[selected.index]?.note" class="border-b px-3 py-1.5 text-[11px] text-muted-foreground">
            {{ expectations[selected.index].note }}
          </p>
          <p v-if="!picks.length" class="border-b px-3 py-1.5 text-[11px] text-muted-foreground">
            Tick a field, or highlight part of a value, to build a condition from this event.
          </p>
          <table class="w-full text-[11px]">
            <tbody>
              <tr v-for="entry in detail" :key="entry.field" class="border-b align-top last:border-0" :data-picked="pickOf(entry.field) ? '' : undefined">
                <td class="py-1 pr-3 pl-3 font-mono whitespace-nowrap" :class="entry.hit ? 'font-semibold text-primary' : 'text-muted-foreground'">
                  <label class="flex cursor-pointer items-center gap-2 max-md:py-1">
                    <Checkbox
                      class="size-3.5"
                      :disabled="!entry.pickable"
                      :model-value="!!pickOf(entry.field)"
                      :aria-label="`Use ${entry.field} in a condition`"
                      @update:model-value="
                        setPick($event === true ? { field: entry.field, modifier: 'equals', value: asValue(entry.value) } : null, entry.field)
                      "
                    />
                    {{ entry.field }}
                  </label>
                </td>
                <td class="w-full py-1 pr-3 font-mono break-all whitespace-pre-wrap max-md:py-2" :class="entry.hit ? 'font-semibold text-primary' : ''">
                  <span :data-value-field="entry.field" v-text="entry.text" />
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <!-- The conditions being built, and what to do with them -->
        <div v-if="picks.length" class="shrink-0 border-t bg-background" data-test-id="data-picks">
          <ul class="max-h-32 overflow-y-auto py-1">
            <li v-for="pick in picks" :key="pick.field" class="flex items-center gap-1.5 px-3 py-0.5 font-mono text-[11px]">
              <span class="shrink-0 font-semibold">{{ pick.field }}</span>
              <Select :model-value="pick.modifier" @update:model-value="setPick({ ...pick, modifier: $event as Modifier })">
                <SelectTrigger size="sm" class="h-6! shrink-0 gap-1 px-1.5 font-sans text-[11px]" :aria-label="`How ${pick.field} is tested`">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem v-for="m in MODIFIERS" :key="m.id" :value="m.id" class="text-xs">{{ m.label }}</SelectItem>
                </SelectContent>
              </Select>
              <span class="min-w-0 flex-1 truncate" :title="`${detectionKey(pick)}: ${pickText(pick.value)}`">{{ pickText(pick.value) }}</span>
              <button class="shrink-0 text-muted-foreground hover:text-foreground" @click="setPick(null, pick.field)">
                <X class="size-3.5" /><span class="sr-only">Remove {{ pick.field }}</span>
              </button>
            </li>
          </ul>
          <div class="flex flex-wrap items-center gap-1.5 border-t px-3 py-1.5">
            <Button
              size="sm"
              class="h-7 px-2.5 text-xs"
              :disabled="!hasRule"
              :title="hasRule ? 'Events must meet these conditions as well' : 'Open a Sigma rule first'"
              @click="craft('require')"
            >
              Add to rule
            </Button>
            <Button
              size="sm"
              variant="outline"
              class="h-7 px-2.5 text-xs"
              :disabled="!hasRule"
              title="Drop events like this one from the rule, in a filter file"
              @click="craft('exclude')"
            >
              Exclude
            </Button>
            <Button size="sm" variant="outline" class="h-7 px-2.5 text-xs" title="A new rule that matches events meeting these conditions" @click="craft('new')"
              >New rule</Button
            >
            <Button v-if="picks.length === 1" size="sm" variant="ghost" class="h-7 px-2 text-xs" @click="showOnly(picks[0].value)">Show only</Button>
            <Button size="sm" variant="ghost" class="ml-auto h-7 gap-1.5 px-2 text-xs" @click="copy(selectionYaml(picks))"
              ><Copy class="size-3.5" />Copy YAML</Button
            >
          </div>
        </div>
      </aside>
    </div>
  </div>
</template>
