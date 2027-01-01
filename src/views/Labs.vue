<script setup lang="ts">
/** The list of recordings. The filters live in the address, so a filtered list can be shared. */
import { computed, onMounted, ref, watch } from "vue";
import { useRoute, useRouter } from "vue-router";
import { useHead } from "@unhead/vue";
import { useStorage, watchDebounced } from "@vueuse/core";
import { ArrowUpRight, ChevronLeft, ChevronRight, X } from "lucide-vue-next";
import {
  PhCrosshairSimple,
  PhDesktop,
  PhEye,
  PhFilmSlate,
  PhListBullets,
  PhMonitorPlay,
  PhRows,
  PhShieldCheck,
  PhSortAscending,
  PhSquaresFour,
  PhWarning,
} from "@phosphor-icons/vue";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { Separator } from "@/components/ui/separator";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { DropdownMenu, DropdownMenuCheckboxItem, DropdownMenuContent, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import FacetMenu, { type FacetOption } from "@/components/labs/FacetMenu.vue";
import LabsSearch from "@/components/labs/LabsSearch.vue";
import LevelText from "@/components/labs/LevelText.vue";
import SystemIcon from "@/components/labs/SystemIcon.vue";
import TestPicture from "@/components/labs/TestPicture.vue";
import RuleGroupIcon from "@/components/sigma/RuleGroupIcon.vue";
import LevelMark from "@/components/workbench/LevelMark.vue";
import {
  LABS_FACETS,
  PLATFORM_NAMES,
  filterTests,
  labsFacets,
  loadLabsIndex,
  markWords,
  platformsOf,
  replayLink,
  sentenceCase,
  systemList,
  systemName,
  systemWanted,
  tacticColor,
  techniqueOf,
  type LabsFacet,
  type LabsFilter,
  type LabsIndex,
  type LabsSort,
  type LabsSuggestion,
  type LabsTest,
} from "@/lib/labs";
import { LEVELS } from "@/lib/ruleLevels";
import { absoluteUrl } from "@/lib/sitemap";

const description = "Atomic Red Team tests recorded on lab machines: screen recordings, the events they logged and the Sigma rules that matched.";
useHead({
  title: "Labs | detection.studio",
  link: [{ rel: "canonical", href: absoluteUrl("/labs") }],
  meta: [
    { name: "description", content: description },
    { property: "og:title", content: "Labs | detection.studio" },
    { property: "og:description", content: description },
    { property: "og:url", content: absoluteUrl("/labs") },
  ],
});

const route = useRoute();
const router = useRouter();
const data = ref<LabsIndex>();
const error = ref<string>();

// ── Filters ─────────────────────────────────────────────────────
const text = (key: string) => (typeof route.query[key] === "string" ? (route.query[key] as string) : "");
const list = (key: string) => text(key).split(",").filter(Boolean);
const filter = computed<Record<LabsFacet, string[]> & LabsFilter>(() => ({
  search: text("q"),
  // Links from before 2026-12-31 say platform=windows and video=1
  system: [...list("platform"), ...list("system")],
  tactic: list("tactic"),
  level: list("level"),
  has: [...(text("video") === "1" ? ["film"] : []), ...list("has")],
}));
const SORTS: Record<LabsSort, string> = { best: "Films first", technique: "Technique", rules: "Most rules", level: "Highest severity" };
const sort = computed<LabsSort>(() => (text("sort") in SORTS ? (text("sort") as LabsSort) : "best"));

function setQuery(change: Record<string, string | undefined>) {
  // Any filter goes back to the first page
  const query = { ...route.query, page: undefined, ...change };
  router.replace({ path: "/labs", query: Object.fromEntries(Object.entries(query).filter(([, v]) => v)) });
}
function setFacet(facet: LabsFacet, values: string[]) {
  setQuery({ ...(facet === "system" && { platform: undefined }), ...(facet === "has" && { video: undefined }), [facet]: values.join(",") });
}
const clearAll = () => {
  search.value = "";
  setQuery({ q: undefined, platform: undefined, video: undefined, system: undefined, tactic: undefined, level: undefined, has: undefined });
};

const search = ref("");
watchDebounced(search, (q) => route.path === "/labs" && q !== text("q") && setQuery({ q: q || undefined }), { debounce: 150 });
watch(
  () => route.query.q,
  () => route.path === "/labs" && (search.value = text("q")),
);
function pick(s: LabsSuggestion) {
  if (s.kind === "technique") {
    search.value = s.id;
    return setQuery({ q: s.id });
  }
  search.value = "";
  setQuery({ q: undefined, tactic: [...new Set([...filter.value.tactic, s.id])].join(",") });
}

const PLATFORMS = Object.entries(PLATFORM_NAMES);
function togglePlatform(id: string) {
  const { system } = filter.value;
  setFacet("system", system.includes(id) ? system.filter((v) => v !== id) : [...system, id]);
}
const link = (t: LabsTest) => replayLink(t.id, systemWanted(t, filter.value.system));

const tactics = computed(() => [...new Set(data.value?.tests.flatMap((t) => t.tactics))].sort());
const FACETS = computed<{ id: LabsFacet; label: string; icon: typeof PhDesktop; options: FacetOption[] }[]>(() => [
  {
    id: "system",
    label: "System",
    icon: PhDesktop,
    options: [
      { value: "windows", label: "Windows" },
      { value: "windows-server-2022", label: "Windows Server 2022", inset: true },
      { value: "windows-server-2025", label: "Windows Server 2025", inset: true },
      { value: "windows-11", label: "Windows 11", inset: true },
      { value: "windows-server-2025-in-domain", label: "Server in a domain", inset: true },
      { value: "domain-controller", label: "Domain controller", inset: true },
      { value: "linux", label: "Linux" },
      { value: "ubuntu-24.04", label: "Ubuntu 24.04", inset: true },
      { value: "debian-13", label: "Debian 13", inset: true },
      { value: "macos", label: "macOS" },
      { value: "macos-15", label: "macOS 15", inset: true },
    ],
  },
  { id: "tactic", label: "Tactic", icon: PhCrosshairSimple, options: tactics.value.map((value) => ({ value, label: sentenceCase(value) })) },
  { id: "level", label: "Severity", icon: PhWarning, options: [...LEVELS].reverse().map((value) => ({ value, label: sentenceCase(value) })) },
  {
    id: "has",
    label: "Has",
    icon: PhMonitorPlay,
    options: [
      { value: "film", label: "A film" },
      { value: "rules", label: "Rules that matched" },
    ],
  },
]);
const counts = computed(() => (data.value ? labsFacets(data.value, filter.value) : undefined));
const active = computed(() =>
  LABS_FACETS.flatMap((facet) =>
    filter.value[facet].map((value) => ({
      facet,
      value,
      label: FACETS.value.find((f) => f.id === facet)?.options.find((o) => o.value === value)?.label ?? sentenceCase(value),
    })),
  ),
);

// ── View ────────────────────────────────────────────────────────
const LAYOUTS = [
  { id: "list", label: "List", icon: PhListBullets },
  { id: "grid", label: "Grid", icon: PhSquaresFour },
  { id: "compact", label: "Compact", icon: PhRows },
] as const;
const DETAILS = [
  ["picture", "Picture"],
  ["technique", "Technique"],
  ["system", "Recorded on"],
  ["tactic", "Tactic"],
  ["rules", "Rules matched"],
  ["level", "Highest severity"],
] as const;
type Detail = (typeof DETAILS)[number][0];
const view = useStorage<{ layout: (typeof LAYOUTS)[number]["id"]; hidden: Detail[] }>("labs-view", { layout: "list", hidden: [] }, undefined, {
  // The page is built without it, so it is read once the page runs
  initOnMounted: true,
  mergeDefaults: true,
});
const shows = (d: Detail) => !view.value.hidden.includes(d);
const toggleDetail = (d: Detail) => (view.value.hidden = shows(d) ? [...view.value.hidden, d] : view.value.hidden.filter((x) => x !== d));
const dense = computed(() => view.value.layout === "compact");

const found = computed(() => (data.value ? filterTests(data.value, filter.value, sort.value) : []));
const size = computed(() => (dense.value ? 60 : 24));
const pages = computed(() => Math.max(1, Math.ceil(found.value.length / size.value)));
const page = computed(() => Math.min(pages.value, Math.max(1, Number.parseInt(text("page"), 10) || 1)));
const rows = computed(() => found.value.slice((page.value - 1) * size.value, page.value * size.value));
const count = (n: number) => n.toLocaleString("en-GB");
function turn(to: number) {
  setQuery({ page: to > 1 ? String(to) : undefined });
  window.scrollTo({ top: 0 });
}

async function load() {
  error.value = undefined;
  try {
    data.value = await loadLabsIndex();
  } catch (e) {
    error.value = e instanceof Error ? e.message : "The recordings did not load.";
  }
}
onMounted(() => {
  search.value = text("q");
  load();
});
</script>

<template>
  <div class="flex min-h-screen w-full flex-col">
    <header class="flex h-14 shrink-0 items-center gap-3 px-4">
      <SidebarTrigger />
      <Separator class="h-4!" orientation="vertical" />
      <h1 class="text-sm font-semibold">Labs</h1>
      <a
        href="https://labs.north.sh"
        target="_blank"
        rel="noopener"
        class="ml-auto flex h-9 items-center gap-1 text-sm text-muted-foreground hover:text-foreground"
        >labs.north.sh<ArrowUpRight class="size-3.5" aria-hidden="true"
      /></a>
    </header>

    <main class="mx-auto w-full max-w-7xl px-4 pb-10">
      <p class="max-w-3xl text-sm text-muted-foreground text-pretty">
        <a href="https://github.com/redcanaryco/atomic-red-team" target="_blank" rel="noopener" class="text-foreground underline underline-offset-4"
          >Atomic Red Team</a
        >
        tests, with the events they logged and the Sigma rules that matched.
      </p>

      <LabsSearch v-model="search" class="mt-4" :data="data" @pick="pick" />

      <div class="mt-3 flex gap-1.5 sm:gap-2" role="group" aria-label="Platform">
        <button
          v-for="[pid, name] in PLATFORMS"
          :key="pid"
          type="button"
          class="flex h-10 items-center justify-center gap-1 rounded-md border px-1 text-[13px] max-sm:flex-auto sm:gap-2 sm:px-3.5 sm:text-sm"
          :class="filter.system.includes(pid) ? 'border-primary bg-primary/15 font-medium' : 'bg-card hover:bg-accent'"
          :aria-pressed="filter.system.includes(pid)"
          @click="togglePlatform(pid)"
        >
          <SystemIcon :platform="pid" class="sm:size-5!" />{{ name
          }}<span v-if="counts" class="text-muted-foreground tabular-nums max-sm:text-xs">{{ count(counts.system[pid] ?? 0) }}</span>
        </button>
      </div>

      <div class="mt-2 flex flex-wrap items-center gap-2">
        <div class="grid w-full grid-cols-4 gap-1.5 sm:flex sm:w-auto sm:gap-2">
          <FacetMenu
            v-for="f in FACETS"
            :key="f.id"
            :label="f.label"
            :icon="f.icon"
            :options="f.options"
            :counts="counts?.[f.id]"
            :model-value="filter[f.id]"
            @update:model-value="setFacet(f.id, $event)"
          >
            <template #icon="{ value }">
              <SystemIcon v-if="value in PLATFORM_NAMES" :platform="value" class="text-muted-foreground" />
              <RuleGroupIcon v-else-if="f.id === 'tactic'" :icon="{ kind: 'tactic', name: value }" :style="{ color: tacticColor(value) }" />
              <LevelMark v-else-if="f.id === 'level'" :level="value" aria-hidden="true" />
              <component
                :is="value === 'film' ? PhFilmSlate : PhShieldCheck"
                v-else-if="f.id === 'has'"
                weight="duotone"
                class="size-4 text-muted-foreground"
                aria-hidden="true"
              />
            </template>
          </FacetMenu>
        </div>

        <div class="flex w-full items-center gap-2 md:ml-auto md:w-auto">
          <Select :model-value="sort" @update:model-value="(v) => setQuery({ sort: v === 'best' ? undefined : String(v) })">
            <SelectTrigger class="min-w-0 flex-1 gap-1.5 px-2.5 pointer-coarse:h-10! md:flex-none" aria-label="Sort by"
              ><PhSortAscending class="size-4" /><span class="truncate"><SelectValue /></span
            ></SelectTrigger>
            <SelectContent
              ><SelectItem v-for="(label, id) in SORTS" :key="id" :value="id">{{
                id === "best" && text("q") ? "Best match" : label
              }}</SelectItem></SelectContent
            >
          </Select>
          <DropdownMenu>
            <DropdownMenuTrigger as-child>
              <Button variant="outline" class="h-9 gap-1.5 px-2.5 font-normal pointer-coarse:h-10"
                ><PhEye weight="duotone" class="size-4 text-muted-foreground" aria-hidden="true" />Show</Button
              >
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" class="w-52">
              <DropdownMenuCheckboxItem
                v-for="[id, label] in DETAILS"
                :key="id"
                class="pointer-coarse:h-10"
                :model-value="shows(id)"
                @update:model-value="toggleDetail(id)"
                @select.prevent
                >{{ label }}</DropdownMenuCheckboxItem
              >
            </DropdownMenuContent>
          </DropdownMenu>
          <div class="flex h-9 shrink-0 rounded-md border p-0.5 pointer-coarse:h-10" role="group" aria-label="Layout">
            <button
              v-for="l in LAYOUTS"
              :key="l.id"
              type="button"
              class="flex w-8 items-center justify-center rounded pointer-coarse:w-10"
              :class="view.layout === l.id ? 'bg-accent text-foreground' : 'text-muted-foreground hover:text-foreground'"
              :aria-pressed="view.layout === l.id"
              :aria-label="l.label"
              :title="l.label"
              @click="view.layout = l.id"
            >
              <component :is="l.icon" class="size-4.5" :weight="view.layout === l.id ? 'fill' : 'regular'" />
            </button>
          </div>
        </div>
      </div>

      <div class="mt-3 flex min-h-7 flex-wrap items-center gap-x-1 gap-y-1 text-sm">
        <span v-if="data" class="mr-2 text-muted-foreground tabular-nums" role="status"
          ><template v-if="found.length !== data.tests.length">{{ count(found.length) }} of </template>{{ count(data.tests.length) }} tests</span
        >
        <button
          v-for="f in active"
          :key="f.facet + f.value"
          type="button"
          class="flex h-7 items-center gap-1 rounded-md border px-2 hover:bg-accent pointer-coarse:h-9"
          :aria-label="`Remove the filter ${f.label}`"
          @click="
            setFacet(
              f.facet,
              filter[f.facet].filter((v) => v !== f.value),
            )
          "
        >
          {{ f.label }}<X class="size-3.5 text-muted-foreground" />
        </button>
        <button
          v-if="active.length || text('q')"
          type="button"
          class="h-7 px-2 text-muted-foreground hover:text-foreground pointer-coarse:h-9"
          @click="clearAll"
        >
          Clear all
        </button>
      </div>

      <div v-if="error" class="mt-3 rounded-lg border p-6 text-sm">
        <p>{{ error }}</p>
        <Button class="mt-3" size="sm" variant="outline" @click="load">Try again</Button>
      </div>

      <div v-else-if="!data" class="mt-2 space-y-2" aria-hidden="true"><Skeleton v-for="i in 10" :key="i" class="h-14 w-full" /></div>

      <div v-else-if="!rows.length" class="mt-2 rounded-lg border p-8 text-center text-sm">
        <p class="text-muted-foreground">No recording fits these filters.</p>
        <Button class="mt-3" size="sm" variant="outline" @click="clearAll">Clear all</Button>
      </div>

      <ul v-else-if="view.layout === 'grid'" class="mt-2 grid grid-cols-2 gap-3 sm:gap-4 md:grid-cols-3 xl:grid-cols-4" data-test-id="labs-grid">
        <li
          v-for="t in rows"
          :key="t.id"
          class="relative flex min-w-0 flex-col overflow-hidden rounded-lg border bg-card shadow-xs transition-shadow hover:shadow-md"
        >
          <TestPicture v-if="shows('picture')" :test="t" large class="aspect-4/3 w-full" />
          <div class="flex flex-1 flex-col gap-1.5 p-2.5 text-xs sm:p-3">
            <!-- The link covers the whole card -->
            <router-link :to="link(t)" class="line-clamp-2 text-sm leading-snug font-medium after:absolute after:inset-0"
              ><template v-for="(p, k) in markWords(t.name, text('q'))" :key="k"
                ><mark v-if="p.hit" class="rounded-xs bg-primary/20 text-inherit">{{ p.text }}</mark
                ><template v-else>{{ p.text }}</template></template
              ></router-link
            >
            <span v-if="shows('technique')" class="truncate text-muted-foreground">{{ t.id }} · {{ data.techniques[techniqueOf(t.id)!] }}</span>
            <span v-if="shows('system')" class="flex items-start gap-1.5 text-muted-foreground"
              ><span class="flex gap-1"><SystemIcon v-for="p in platformsOf(t)" :key="p" :platform="p" class="size-3.5!" /></span
              ><span class="line-clamp-2">{{ t.on.length ? systemList(t.on) : systemName(t.system, t.platform) }}</span></span
            >
            <span v-if="shows('tactic') && t.tactics.length" class="flex items-center gap-1.5"
              ><RuleGroupIcon :icon="{ kind: 'tactic', name: t.tactics[0] }" class="size-3.5!" :style="{ color: tacticColor(t.tactics[0]) }" /><span
                class="truncate"
                >{{ sentenceCase(t.tactics[0]) }}</span
              ><span v-if="t.tactics.length > 1" class="text-muted-foreground">+{{ t.tactics.length - 1 }}</span></span
            >
            <span v-if="t.rules && (shows('rules') || shows('level'))" class="mt-auto flex items-center gap-1.5 pt-1"
              ><template v-if="shows('level') && t.level"><LevelMark :level="t.level" /><LevelText :level="t.level" class="max-sm:hidden" /></template
              ><span v-if="shows('rules')" class="ml-auto tabular-nums">{{ t.rules }} {{ t.rules === 1 ? "rule" : "rules" }}</span></span
            >
          </div>
        </li>
      </ul>

      <div v-else class="mt-2 overflow-hidden rounded-lg border bg-card">
        <table class="w-full table-fixed text-sm" data-test-id="labs-table">
          <thead class="border-b text-left text-xs text-muted-foreground">
            <tr>
              <th scope="col" class="px-3 py-2 font-medium">Test</th>
              <th v-if="shows('system')" scope="col" class="hidden w-52 px-3 py-2 font-medium md:table-cell">Recorded on</th>
              <th v-if="shows('tactic')" scope="col" class="hidden w-56 px-3 py-2 font-medium lg:table-cell">Tactic</th>
              <th v-if="shows('rules')" scope="col" class="w-16 px-3 py-2 text-right font-medium sm:w-32">
                Rules<span class="hidden sm:inline"> matched</span>
              </th>
              <th v-if="shows('level')" scope="col" class="w-10 py-2 font-medium sm:w-36 sm:px-3"><span class="max-sm:sr-only">Highest severity</span></th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="t in rows" :key="t.id" class="relative border-b last:border-b-0 hover:bg-accent/50">
              <td class="px-3" :class="dense ? 'py-1 pointer-coarse:py-2' : 'py-2'">
                <div class="flex items-center gap-3">
                  <TestPicture v-if="shows('picture') && !dense" :test="t" class="h-12 w-16 rounded border" />
                  <span class="min-w-0" :class="dense && 'flex flex-1 items-baseline gap-2'">
                    <!-- The link covers the whole row -->
                    <router-link :to="link(t)" class="font-medium leading-snug after:absolute after:inset-0" :class="dense ? 'truncate' : 'line-clamp-2'"
                      ><template v-for="(p, k) in markWords(t.name, text('q'))" :key="k"
                        ><mark v-if="p.hit" class="rounded-xs bg-primary/20 text-inherit">{{ p.text }}</mark
                        ><template v-else>{{ p.text }}</template></template
                      ></router-link
                    >
                    <span v-if="shows('technique')" class="text-xs text-muted-foreground" :class="dense ? 'shrink-0 max-sm:hidden' : 'mt-0.5 block truncate'"
                      >{{ t.id }}<template v-if="!dense"> · {{ data.techniques[techniqueOf(t.id)!] }}</template></span
                    >
                  </span>
                </div>
              </td>
              <td v-if="shows('system')" class="hidden px-3 md:table-cell">
                <span class="flex items-start gap-2"
                  ><span class="mt-0.5 flex gap-1 text-muted-foreground"><SystemIcon v-for="p in platformsOf(t)" :key="p" :platform="p" /></span
                  ><span :class="dense && 'truncate'">{{ t.on.length ? systemList(t.on) : systemName(t.system, t.platform) }}</span></span
                >
              </td>
              <td v-if="shows('tactic')" class="hidden px-3 lg:table-cell">
                <span v-for="name in dense ? t.tactics.slice(0, 1) : t.tactics" :key="name" class="flex items-center gap-2"
                  ><RuleGroupIcon :icon="{ kind: 'tactic', name }" :style="{ color: tacticColor(name) }" /><span class="truncate">{{
                    sentenceCase(name)
                  }}</span></span
                >
              </td>
              <td v-if="shows('rules')" class="px-3 text-right tabular-nums">{{ t.rules || "" }}</td>
              <td v-if="shows('level')" class="sm:px-3">
                <span v-if="t.level" class="flex items-center gap-2"
                  ><LevelMark :level="t.level" /><LevelText :level="t.level" class="max-sm:hidden" aria-hidden="true"
                /></span>
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      <div v-if="pages > 1" class="mt-3 flex items-center justify-between text-sm text-muted-foreground">
        <span class="tabular-nums">{{ count((page - 1) * size + 1) }} to {{ count(Math.min(page * size, found.length)) }} of {{ count(found.length) }}</span>
        <div class="flex gap-1">
          <Button variant="outline" size="icon" aria-label="Previous page" :disabled="page === 1" @click="turn(page - 1)"><ChevronLeft /></Button>
          <Button variant="outline" size="icon" aria-label="Next page" :disabled="page === pages" @click="turn(page + 1)"><ChevronRight /></Button>
        </div>
      </div>
    </main>
  </div>
</template>
