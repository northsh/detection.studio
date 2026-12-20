<script lang="ts" setup>
/** The test library: built-in scenarios, imported atomics and the user's own tests, with each one's last outcome. */
import { computed, ref } from "vue";
import { Check, CircleDashed, Download, LoaderCircle, Plus, Search, X } from "lucide-vue-next";
import { Button } from "@/components/ui/button";
import { useLab, verdict } from "@/composables/useLab";
import type { Scenario } from "@/lib/lab/scenario";

const lab = useLab();
defineEmits<{ import: [] }>();

const filter = ref("");
const GROUPS: { origin: Scenario["origin"]; label: string }[] = [
  { origin: "builtin", label: "Scenarios" },
  { origin: "atomic", label: "Atomic Red Team" },
  { origin: "custom", label: "Your tests" },
];

const groups = computed(() => {
  const needle = filter.value.trim().toLowerCase();
  const shown = lab.tests.value.filter((t) => !needle || `${t.title} ${t.attack ?? ""} ${t.id}`.toLowerCase().includes(needle));
  return GROUPS.map((g) => ({ ...g, tests: shown.filter((t) => (t.origin ?? "builtin") === g.origin) })).filter((g) => g.tests.length);
});

const state = (id: string) => {
  if (lab.running.value?.id === id) return "running";
  if (lab.queue.value.includes(id)) return "queued";
  return verdict(lab.results[id]).tone;
};
</script>

<template>
  <div class="flex h-full min-h-0 flex-col">
    <div class="flex h-9 shrink-0 items-center gap-2 border-b px-2.5">
      <Search class="size-3.5 shrink-0 text-muted-foreground" />
      <input
        v-model="filter"
        placeholder="Filter tests"
        aria-label="Filter tests"
        class="h-full min-w-0 flex-1 bg-transparent text-sm outline-none placeholder:text-muted-foreground"
      />
    </div>

    <div class="min-h-0 flex-1 overflow-y-auto py-1" data-test-id="lab-tests">
      <template v-for="group in groups" :key="group.origin">
        <p class="px-2.5 pt-2 pb-1 text-[11px] font-medium tracking-wide text-muted-foreground uppercase">{{ group.label }}</p>
        <button
          v-for="test in group.tests"
          :key="test.id"
          class="flex w-full items-start gap-2 border-l-2 px-2.5 py-1.5 text-left hover:bg-muted/50"
          :class="test.id === lab.selectedId.value ? 'border-primary bg-muted/60' : 'border-transparent'"
          @click="lab.select(test.id)"
          @dblclick="lab.run([test.id])"
        >
          <span class="mt-0.5 shrink-0">
            <LoaderCircle v-if="state(test.id) === 'running'" class="size-3.5 animate-spin text-muted-foreground" />
            <X v-else-if="state(test.id) === 'wrong'" class="size-3.5 text-destructive" />
            <Check v-else-if="state(test.id) === 'ok'" class="size-3.5 text-muted-foreground" />
            <CircleDashed v-else class="size-3.5 text-muted-foreground/50" />
          </span>
          <span class="min-w-0 flex-1">
            <span class="block truncate text-sm leading-5" :class="test.id === lab.selectedId.value ? 'font-medium' : ''">{{ test.title }}</span>
            <span class="flex gap-2 text-xs leading-4 text-muted-foreground tabular-nums">
              <span v-if="test.attack">{{ test.attack }}</span>
              <span>{{ test.steps.length }} {{ test.steps.length === 1 ? "step" : "steps" }}</span>
              <span v-if="state(test.id) === 'queued'">Queued</span>
              <span v-else-if="lab.results[test.id]" :class="state(test.id) === 'wrong' ? 'font-medium text-destructive' : ''">{{
                verdict(lab.results[test.id]).text
              }}</span>
            </span>
          </span>
        </button>
      </template>
      <p v-if="!groups.length" class="px-2.5 py-3 text-sm text-muted-foreground">0 tests match "{{ filter }}".</p>
    </div>

    <div class="flex shrink-0 gap-1.5 border-t p-1.5">
      <Button size="sm" variant="outline" class="h-7 flex-1 text-xs" data-test-id="lab-import" @click="$emit('import')"
        ><Download class="size-3.5" /> Atomic test</Button
      >
      <Button size="sm" variant="outline" class="h-7 flex-1 text-xs" @click="lab.create()"><Plus class="size-3.5" /> New test</Button>
    </div>
  </div>
</template>
