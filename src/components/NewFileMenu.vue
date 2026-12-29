<script setup lang="ts">
/** The "+" menu of the file list: published rules by search, templates, pipelines and lab files */
import { computed, nextTick, ref, watch, type Component } from "vue";
import { useRouter } from "vue-router";
import { LoaderCircle } from "lucide-vue-next";
import { PhArrowLeft, PhBookOpen, PhBooks, PhDesktopTower, PhFlask, PhFlowArrow, PhFunnel, PhLinkSimple, PhMagnifyingGlass, PhPlus } from "@phosphor-icons/vue";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import LabAtomicDialog from "@/components/lab/LabAtomicDialog.vue";
import RuleGroupIcon from "@/components/sigma/RuleGroupIcon.vue";
import LevelMark from "@/components/workbench/LevelMark.vue";
import { useImportRule } from "@/composables/useImportRule";
import { useNewFile } from "@/composables/useNewFile";
import { LAB_EXAMPLES } from "@/composables/useStudioLab";
import { findCommand, rank } from "@/lib/commands";
import { TEST_TEMPLATE, VM_TEMPLATE } from "@/lib/lab/files";
import { examplePickerOpen } from "@/lib/openDocsExample";
import { publisher } from "@/lib/ruleSources";
import { productName, sourceName } from "@/lib/ruleTree";
import { useSigmaRulesStore } from "@/stores/SigmaBrowserStore";
import { pipelineExampleIcon } from "@/templates/pipelines/icons";
import { RULE_TEMPLATES } from "@/templates/ruleTemplates";

interface Row {
  key: string;
  title: string;
  /** At the right edge: the log, the publisher or how it counts */
  note?: string;
  /** A product's logo */
  product?: string;
  icon?: unknown;
  level?: string;
  /** Leads to another list instead of adding a file */
  view?: View;
  test?: string;
  example?: string;
  run?: () => unknown;
}
type View = "all" | "pipeline" | "lab";
interface Section {
  title: string;
  rows: Row[];
}

const router = useRouter();
const rules = useSigmaRulesStore();
const { importRule } = useImportRule();
const { newFile, newPipeline, newLabExample, newLabFile, selectedSiemName, pipelineExamples } = useNewFile();

const open = ref(false);
const view = ref<View>("all");
const query = ref("");
const at = ref(0);
const loading = ref("");
const atomicOpen = ref(false);
const list = ref<HTMLElement | null>(null);

watch(open, (is) => {
  if (!is) return;
  view.value = "all";
  query.value = "";
  void rules.fetchRules();
});

const templates = computed<Row[]>(() =>
  RULE_TEMPLATES.map((t) => ({ key: t.id, title: t.title, note: t.log, product: t.product, run: () => newFile(t.type, t.id) })),
);
const isCorrelation = new Set(RULE_TEMPLATES.filter((t) => t.type === "correlation").map((t) => t.id));

const pipelineSections = computed<Section[]>(() => {
  const rows = (list: { id: string; title: string }[]) =>
    list.map((e): Row => ({ key: `pipeline-${e.id}`, title: e.title, icon: pipelineExampleIcon(e.id), example: e.id, run: () => newPipeline(e.id) }));
  const { specific, generic } = pipelineExamples.value;
  return [
    { title: `Pipelines for ${selectedSiemName.value}`, rows: rows(specific) },
    { title: "Pipelines for any SIEM", rows: rows(generic) },
  ].filter((s) => s.rows.length);
});
const labSections: Section[] = [
  {
    title: "Lab tests",
    rows: [
      { key: "lab-blank", title: "Blank test", icon: PhFlask, run: () => newLabFile("test", "new_test", TEST_TEMPLATE) },
      { key: "lab-atomic", title: "Atomic Red Team technique", note: "By ID", icon: PhFlask, test: "new-lab-atomic", run: () => (atomicOpen.value = true) },
    ],
  },
  {
    title: "Examples with their rule",
    rows: LAB_EXAMPLES.map((e): Row => ({ key: `lab-${e.id}`, title: e.title, note: e.attack, icon: PhFlask, example: e.id, run: () => newLabExample(e.id) })),
  },
];

/** Rules of the browser that fit the search */
const MOST = 40;
const found = computed(() => {
  if (!query.value.trim()) return [];
  return rank(
    rules.rules,
    query.value,
    (r) => [r.title, `${r.logsource?.product ?? ""} ${sourceName(r)} ${(r.tags ?? []).join(" ").replaceAll("attack.", "")} ${r.id} ${publisher(r)}`],
    MOST + 1,
  );
});

const sections = computed<Section[]>(() => {
  if (view.value === "pipeline") return pipelineSections.value;
  if (view.value === "lab") return labSections;
  if (query.value.trim()) {
    const own = [...templates.value, ...pipelineSections.value.flatMap((s) => s.rows), ...labSections.flatMap((s) => s.rows)];
    const fits = rank(own, query.value, (r) => [r.title, `${r.note ?? ""} ${r.product ? productName(r.product) : ""}`], 4);
    return [
      {
        title: "Published rules",
        rows: found.value.slice(0, MOST).map((r) => ({
          key: `rule-${r.path}`,
          title: r.title,
          note: publisher(r),
          product: r.logsource?.product ?? "",
          level: r.level,
          run: () => load(r),
        })),
      },
      { title: "Templates", rows: fits },
    ].filter((s) => s.rows.length);
  }
  return [
    { title: "Rules", rows: templates.value.filter((r) => !isCorrelation.has(r.key)) },
    { title: "Correlations", rows: templates.value.filter((r) => isCorrelation.has(r.key)) },
  ];
});
/** The files beside rules, in one line under the search */
const kinds: Row[] = [
  { key: "filter", title: "Filter", icon: PhFunnel, run: () => newFile("filter") },
  { key: "pipeline", title: "Pipeline", icon: PhFlowArrow, view: "pipeline", test: "new-pipeline" },
  { key: "lab", title: "Lab test", icon: PhFlask, view: "lab", test: "new-lab-test" },
  { key: "vm", title: "Lab VM", icon: PhDesktopTower, run: () => newLabFile("vm", "linux_vm", VM_TEMPLATE) },
];
const rows = computed(() => sections.value.flatMap((s) => s.rows));
/** With no search nothing is marked, so Enter in the box adds nothing by accident */
watch([query, view], () => (at.value = query.value.trim() ? 0 : -1), { immediate: true });
const more = computed(() => found.value.length > MOST);

async function load(rule: (typeof rules.rules)[number]) {
  loading.value = `rule-${rule.path}`;
  await importRule(rule);
  loading.value = "";
}
async function choose(row?: Row) {
  if (!row || loading.value) return;
  if (row.view) {
    view.value = row.view;
    return;
  }
  await row.run?.();
  open.value = false;
}
async function move(by: number) {
  if (!rows.value.length) return;
  at.value = (Math.max(at.value, by > 0 ? -1 : 0) + by + rows.value.length) % rows.value.length;
  await nextTick();
  list.value?.querySelector('[aria-selected="true"]')?.scrollIntoView({ block: "nearest" });
}
function browse() {
  open.value = false;
  // The browser opens on the same search
  void rules.searchRules(query.value.trim());
  router.push("/browser");
}
const footer: { title: string; icon: Component; run: () => unknown }[] = [
  { title: "Rule browser", icon: PhBooks, run: browse },
  { title: "Handbook", icon: PhBookOpen, run: () => (examplePickerOpen.value = true) },
  { title: "Share link", icon: PhLinkSimple, run: () => findCommand("workspace.import")?.run() },
];
</script>

<template>
  <Popover v-model:open="open">
    <PopoverTrigger as-child>
      <button
        type="button"
        class="inline-flex size-5.5 items-center justify-center rounded-sm bg-primary text-primary-foreground hover:bg-primary/90"
        data-test-id="new-sigma-rule"
        aria-label="New file"
        title="New file"
      >
        <PhPlus weight="bold" class="size-3.5" />
      </button>
    </PopoverTrigger>
    <PopoverContent
      align="start"
      :collision-padding="8"
      class="flex max-h-[min(36rem,var(--reka-popover-content-available-height))] w-[min(25rem,calc(100vw-1rem))] flex-col gap-0 overflow-hidden p-0 text-[13px]"
      data-test-id="new-file"
    >
      <div class="flex h-9 shrink-0 items-center gap-2 border-b px-2.5">
        <button v-if="view !== 'all'" type="button" class="-ml-1 flex items-center gap-2 font-medium" @click="view = 'all'">
          <PhArrowLeft class="size-4" />Back
        </button>
        <template v-else>
          <PhMagnifyingGlass class="size-4 shrink-0 text-muted-foreground" />
          <input
            v-model="query"
            type="text"
            :placeholder="rules.rules.length ? `Search ${rules.rules.length.toLocaleString('en')} published rules` : 'Search published rules'"
            aria-label="Search published rules"
            spellcheck="false"
            autocomplete="off"
            class="h-full min-w-0 flex-1 bg-transparent outline-none placeholder:text-muted-foreground max-md:text-base"
            @keydown.down.prevent="move(1)"
            @keydown.up.prevent="move(-1)"
            @keydown.enter.prevent="choose(rows[at])"
          />
          <LoaderCircle v-if="rules.isLoading" class="size-3.5 shrink-0 animate-spin text-muted-foreground" />
        </template>
      </div>

      <div v-if="view === 'all' && !query.trim()" class="flex h-9 shrink-0 divide-x border-b">
        <button
          v-for="kind in kinds"
          :key="kind.key"
          type="button"
          :data-test-id="kind.test"
          class="flex min-w-0 flex-1 items-center justify-center gap-1.5 hover:bg-accent focus-visible:bg-accent focus-visible:outline-none"
          @click="choose(kind)"
        >
          <component :is="kind.icon as Component" weight="duotone" class="size-4 shrink-0 text-muted-foreground" />{{ kind.title }}
        </button>
      </div>

      <div
        ref="list"
        class="min-h-0 flex-1 overflow-y-auto py-1"
        role="listbox"
        aria-label="New file"
        :data-test-id="view === 'pipeline' ? 'pipeline-examples' : undefined"
      >
        <section v-for="s in sections" :key="s.title" class="pb-1">
          <h3 class="flex h-6 items-center px-2.5 text-[11px] font-medium text-muted-foreground">{{ s.title }}</h3>
          <button
            v-for="row in s.rows"
            :key="row.key"
            type="button"
            role="option"
            :aria-selected="rows[at]?.key === row.key"
            :data-test-id="row.test"
            :data-example="row.example"
            class="flex h-7 w-full items-center gap-2 px-2.5 text-left hover:bg-accent focus-visible:bg-accent focus-visible:outline-none aria-selected:bg-accent pointer-coarse:h-9"
            @click="choose(row)"
          >
            <LoaderCircle v-if="loading === row.key" class="size-4 shrink-0 animate-spin" />
            <component :is="row.icon as Component" v-else-if="row.icon" weight="duotone" class="size-4 shrink-0 text-muted-foreground" />
            <span v-else class="flex size-4 shrink-0 items-center justify-center"><RuleGroupIcon :icon="{ kind: 'product', name: row.product ?? '' }" /></span>
            <span class="min-w-0 flex-1 truncate" :title="row.title">{{ row.title }}</span>
            <LevelMark v-if="row.level" :level="row.level" />
            <span v-if="row.note" class="max-w-32 shrink-0 truncate text-xs text-muted-foreground">{{ row.note }}</span>
          </button>
        </section>
        <p v-if="!rows.length" class="px-2.5 py-3 text-xs text-muted-foreground">
          {{ rules.isLoading ? "Loading the rules" : (rules.error ?? "Nothing fits this search.") }}
        </p>
        <button v-if="more" type="button" class="h-7 w-full px-2.5 text-left text-xs font-medium text-primary hover:underline" @click="browse">
          See every match in the rule browser
        </button>
      </div>

      <div v-if="view === 'all'" class="flex h-8 shrink-0 divide-x border-t text-xs text-muted-foreground">
        <button
          v-for="f in footer"
          :key="f.title"
          type="button"
          class="flex min-w-0 flex-1 items-center justify-center gap-1.5 hover:bg-accent hover:text-foreground"
          @click="
            open = false;
            f.run();
          "
        >
          <component :is="f.icon" weight="duotone" class="size-3.5 shrink-0" /><span class="truncate">{{ f.title }}</span>
        </button>
      </div>
    </PopoverContent>
  </Popover>
  <LabAtomicDialog v-model:open="atomicOpen" @imported="(file) => newLabFile('test', file.name, file.content)" />
</template>
