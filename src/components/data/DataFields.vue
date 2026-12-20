<script lang="ts" setup>
/** Every field of the rule and of the data in one table: which the rule reads, how many events carry each, and a value. */
import { computed, ref } from "vue";
import { Search } from "lucide-vue-next";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import type { FieldStat } from "@/lib/sampleData";

const props = defineProps<{
  stats: FieldStat[];
  /** Events the statistics were counted over. */
  total: number;
  ruleFields: string[];
  missingFields: string[];
  /** Data fields named by the evaluator, for data the table could not read itself. */
  dataFields: string[];
}>();

const filter = ref("");

const rows = computed(() => {
  const byField = new Map(props.stats.map((s) => [s.field, s]));
  const rule = new Set(props.ruleFields);
  const missing = props.missingFields.map((field) => ({ field, rule: true, missing: true, stat: undefined as FieldStat | undefined }));
  const read = props.ruleFields
    .filter((f) => !props.missingFields.includes(f))
    .map((field) => ({ field, rule: true, missing: false, stat: byField.get(field) }));
  const names = props.stats.length ? props.stats.map((s) => s.field) : props.dataFields;
  const rest = names.filter((f) => !rule.has(f)).map((field) => ({ field, rule: false, missing: false, stat: byField.get(field) }));
  const needle = filter.value.trim().toLowerCase();
  const all = [...missing, ...read, ...rest];
  return needle ? all.filter((r) => r.field.toLowerCase().includes(needle) || r.stat?.example.toLowerCase().includes(needle)) : all;
});

const share = (count: number) => (props.total ? `${Math.round((count / props.total) * 100)}%` : "");
</script>

<template>
  <div class="flex h-full min-h-0 flex-col">
    <div class="flex h-9 shrink-0 items-center gap-3 border-b px-3">
      <div class="relative min-w-0 flex-1 sm:max-w-72">
        <Search class="absolute top-1/2 left-2 size-3.5 -translate-y-1/2 text-muted-foreground" />
        <Input v-model="filter" class="h-7 pl-7 text-xs" placeholder="Filter fields" aria-label="Filter fields" />
      </div>
      <p class="min-w-0 truncate text-xs text-muted-foreground">
        The rule reads {{ ruleFields.length }} {{ ruleFields.length === 1 ? "field" : "fields" }}.
        <span v-if="missingFields.length" class="font-medium text-destructive">
          {{ missingFields.length }} {{ missingFields.length === 1 ? "is" : "are" }} absent from the data, so a field mapping pipeline may be needed.
        </span>
      </p>
    </div>
    <div class="min-h-0 flex-1 overflow-auto [&>[data-slot=table-container]]:overflow-visible">
      <Table class="text-[11px]">
        <TableHeader class="sticky top-0 z-10 bg-background shadow-[inset_0_-1px_0_var(--border)]">
          <TableRow class="border-0 hover:bg-transparent">
            <TableHead class="h-7 px-3 text-[11px] font-normal text-muted-foreground">Field</TableHead>
            <TableHead class="h-7 px-2 text-[11px] font-normal text-muted-foreground">Rule</TableHead>
            <TableHead class="h-7 px-2 text-right text-[11px] font-normal text-muted-foreground">Events</TableHead>
            <TableHead class="h-7 px-2 text-right text-[11px] font-normal text-muted-foreground">Values</TableHead>
            <TableHead class="h-7 w-full px-2 text-[11px] font-normal text-muted-foreground">Example</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          <TableRow v-for="row in rows" :key="row.field">
            <TableCell class="px-3 py-1 font-mono" :class="row.missing ? 'font-semibold text-destructive' : row.rule ? 'font-semibold' : ''">{{
              row.field
            }}</TableCell>
            <TableCell class="px-2 py-1" :class="row.missing ? 'font-medium text-destructive' : 'text-muted-foreground'">
              {{ row.missing ? "Absent from the data" : row.rule ? "Read" : "" }}
            </TableCell>
            <TableCell class="px-2 py-1 text-right tabular-nums">
              <template v-if="row.stat"
                >{{ row.stat.count.toLocaleString() }} <span class="text-muted-foreground">{{ share(row.stat.count) }}</span></template
              >
            </TableCell>
            <TableCell class="px-2 py-1 text-right text-muted-foreground tabular-nums">
              <template v-if="row.stat">{{ row.stat.distinct >= 50 ? "50+" : row.stat.distinct }}</template>
            </TableCell>
            <TableCell class="max-w-0 truncate px-2 py-1 font-mono text-muted-foreground">{{ row.stat?.example }}</TableCell>
          </TableRow>
        </TableBody>
      </Table>
      <p v-if="!rows.length" class="px-3 py-6 text-sm text-muted-foreground">0 fields match "{{ filter }}".</p>
    </div>
  </div>
</template>
