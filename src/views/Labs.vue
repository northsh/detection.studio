<script setup lang="ts">
/** The list of recordings. The filters live in the address, so a filtered list can be shared. */
import { computed, onMounted, ref, watch } from "vue";
import { useRoute, useRouter } from "vue-router";
import { useHead } from "@unhead/vue";
import { watchDebounced } from "@vueuse/core";
import { ChevronLeft, ChevronRight, Play, Search, Terminal } from "lucide-vue-next";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { Separator } from "@/components/ui/separator";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import LevelText from "@/components/labs/LevelText.vue";
import SystemIcon from "@/components/labs/SystemIcon.vue";
import RuleGroupIcon from "@/components/sigma/RuleGroupIcon.vue";
import LevelMark from "@/components/workbench/LevelMark.vue";
import { clock, filterTests, loadLabsIndex, posterUrl, replayLink, sentenceCase, systemList, systemName, techniqueOf, type LabsIndex } from "@/lib/labs";
import { absoluteUrl } from "@/lib/sitemap";

const PAGE = 25;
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

const text = (key: string) => (typeof route.query[key] === "string" ? (route.query[key] as string) : "");
const video = computed(() => text("video") === "1");
const platform = computed(() => text("platform"));
const system = computed(() => text("system"));
const tactic = computed(() => text("tactic"));
const SYSTEMS = [
  {
    platform: "windows",
    systems: [
      ["windows-server-2022", "Windows Server 2022"],
      ["windows-server-2025", "Windows Server 2025"],
      ["windows-11", "Windows 11"],
      ["windows-server-2025-in-domain", "Server in a domain"],
      ["domain-controller", "Domain controller"],
    ],
  },
  {
    platform: "linux",
    systems: [
      ["ubuntu-24.04", "Ubuntu 24.04"],
      ["debian-13", "Debian 13"],
    ],
  },
];
const search = ref("");

function setQuery(change: Record<string, string | undefined>) {
  // Any filter goes back to the first page
  const query = { ...route.query, page: undefined, ...change };
  router.replace({ path: "/labs", query: Object.fromEntries(Object.entries(query).filter(([, v]) => v)) });
}
const pickSystem = (v: string) => {
  const whole = SYSTEMS.some((g) => g.platform === v);
  setQuery({ platform: whole ? v : undefined, system: whole || v === "any" ? undefined : v });
};
watchDebounced(search, (q) => route.path === "/labs" && q !== text("q") && setQuery({ q: q || undefined }), { debounce: 200 });
watch(
  () => route.query.q,
  () => route.path === "/labs" && (search.value = text("q")),
);

const tactics = computed(() => [...new Set(data.value?.tests.flatMap((t) => t.tactics))].sort());
const found = computed(() =>
  data.value ? filterTests(data.value, { search: text("q"), video: video.value, platform: platform.value, system: system.value, tactic: tactic.value }) : [],
);
const pages = computed(() => Math.max(1, Math.ceil(found.value.length / PAGE)));
const page = computed(() => Math.min(pages.value, Math.max(1, Number.parseInt(text("page"), 10) || 1)));
const rows = computed(() => found.value.slice((page.value - 1) * PAGE, page.value * PAGE));
const clips = computed(() => data.value?.tests.filter((t) => t.seconds).length ?? 0);
const count = (n: number) => n.toLocaleString("en-GB");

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
    </header>

    <main class="mx-auto w-full max-w-7xl px-4 pb-10">
      <p class="max-w-3xl text-sm text-muted-foreground text-pretty">
        <a href="https://github.com/redcanaryco/atomic-red-team" target="_blank" rel="noopener" class="text-foreground underline underline-offset-4"
          >Atomic Red Team</a
        >
        tests, with the events they logged and the Sigma rules that matched.
      </p>

      <div class="mt-4 flex flex-wrap items-center gap-2">
        <div class="relative w-full sm:w-72">
          <Search class="absolute left-2.5 top-2.5 size-4 text-muted-foreground" />
          <Input v-model="search" type="search" class="pl-8" placeholder="Test or technique, e.g. mshta" aria-label="Search recordings" />
        </div>
        <div class="flex rounded-md border p-0.5" role="group" aria-label="Kind of recording">
          <button
            v-for="[label, on] in [
              ['All', false],
              ['With video', true],
            ] as const"
            :key="label"
            type="button"
            class="rounded px-3 py-1 text-sm"
            :class="video === on ? 'bg-accent font-medium text-foreground' : 'text-muted-foreground hover:text-foreground'"
            :aria-pressed="video === on"
            @click="setQuery({ video: on ? '1' : undefined })"
          >
            {{ label }}<span v-if="on && clips" class="ml-1.5 tabular-nums text-muted-foreground">{{ clips }}</span>
          </button>
        </div>
        <Select :model-value="system || platform || 'any'" @update:model-value="(v) => pickSystem(String(v))">
          <SelectTrigger class="w-56" aria-label="System"><SelectValue /></SelectTrigger>
          <SelectContent>
            <SelectItem value="any">Any system</SelectItem>
            <template v-for="group in SYSTEMS" :key="group.platform">
              <SelectItem :value="group.platform"
                ><span class="flex items-center gap-2"><SystemIcon :platform="group.platform" />{{ sentenceCase(group.platform) }}</span></SelectItem
              >
              <SelectItem v-for="[value, label] in group.systems" :key="value" :value="value" class="pl-8">{{ label }}</SelectItem>
            </template>
          </SelectContent>
        </Select>
        <Select :model-value="tactic || 'any'" @update:model-value="(v) => setQuery({ tactic: v === 'any' ? undefined : String(v) })">
          <SelectTrigger class="w-48" aria-label="Tactic"><SelectValue /></SelectTrigger>
          <SelectContent>
            <SelectItem value="any">Any tactic</SelectItem>
            <SelectItem v-for="t in tactics" :key="t" :value="t">{{ sentenceCase(t) }}</SelectItem>
          </SelectContent>
        </Select>
      </div>

      <div v-if="error" class="mt-6 rounded-lg border p-6 text-sm">
        <p>{{ error }}</p>
        <Button class="mt-3" size="sm" variant="outline" @click="load">Try again</Button>
      </div>

      <div v-else class="mt-4 overflow-hidden rounded-lg border bg-card">
        <table class="w-full table-fixed text-sm" data-test-id="labs-table">
          <thead class="border-b text-left text-xs text-muted-foreground">
            <tr>
              <th scope="col" class="px-3 py-2 font-medium">Test</th>
              <th scope="col" class="hidden w-52 px-3 py-2 font-medium md:table-cell">Recorded on</th>
              <th scope="col" class="hidden w-48 px-3 py-2 font-medium xl:table-cell">Tactic</th>
              <th scope="col" class="w-16 px-3 py-2 text-right font-medium sm:w-32">Rules<span class="hidden sm:inline"> matched</span></th>
              <th scope="col" class="hidden w-32 px-3 py-2 font-medium lg:table-cell">Highest level</th>
            </tr>
          </thead>
          <tbody v-if="data">
            <tr v-for="t in rows" :key="t.id" class="relative border-b last:border-b-0 hover:bg-accent/50">
              <td class="px-3 py-2">
                <div class="flex items-center gap-3">
                  <span class="relative flex h-12 w-16 shrink-0 items-center justify-center overflow-hidden rounded border bg-muted text-muted-foreground">
                    <template v-if="t.film && t.seconds">
                      <img :src="posterUrl(t.film, true)" alt="" width="64" height="48" loading="lazy" class="size-full object-cover" />
                      <span class="absolute inset-0 flex items-center justify-center bg-black/25"><Play class="size-4 fill-white text-white" /></span>
                      <span class="absolute bottom-0 right-0 rounded-tl bg-black/80 px-1 text-[10px] leading-4 tabular-nums text-white">{{
                        clock(t.seconds)
                      }}</span>
                    </template>
                    <Terminal v-else class="size-4 opacity-60" />
                  </span>
                  <span class="min-w-0">
                    <!-- The link covers the whole row -->
                    <router-link :to="replayLink(t.id)" class="line-clamp-2 font-medium leading-snug after:absolute after:inset-0">{{ t.name }}</router-link>
                    <span class="mt-0.5 block truncate text-xs text-muted-foreground">{{ t.id }} · {{ data.techniques[techniqueOf(t.id)!] }}</span>
                  </span>
                </div>
              </td>
              <td class="hidden px-3 py-2 md:table-cell">
                <span class="flex items-start gap-2"
                  ><SystemIcon :platform="t.platform" class="mt-0.5 text-muted-foreground" /><span>{{
                    t.on.length ? systemList(t.on) : systemName(t.system, t.platform)
                  }}</span></span
                >
              </td>
              <td class="hidden px-3 py-2 xl:table-cell">
                <span v-for="name in t.tactics" :key="name" class="flex items-center gap-2"
                  ><RuleGroupIcon :icon="{ kind: 'tactic', name }" />{{ sentenceCase(name) }}</span
                >
              </td>
              <td class="px-3 py-2 text-right tabular-nums">{{ t.rules || "" }}</td>
              <td class="hidden px-3 py-2 lg:table-cell">
                <span v-if="t.level" class="flex items-center gap-2"><LevelMark :level="t.level" aria-hidden="true" /><LevelText :level="t.level" /></span>
              </td>
            </tr>
          </tbody>
          <tbody v-else aria-hidden="true">
            <tr v-for="i in 10" :key="i" class="border-b last:border-b-0">
              <td class="px-3 py-2" colspan="5"><Skeleton class="h-12 w-full" /></td>
            </tr>
          </tbody>
        </table>
        <p v-if="data && !rows.length" class="p-8 text-center text-sm text-muted-foreground">No recording fits these filters.</p>
      </div>

      <div v-if="data && rows.length" class="mt-3 flex items-center justify-between text-sm text-muted-foreground">
        <span class="tabular-nums">{{ count((page - 1) * PAGE + 1) }} to {{ count(Math.min(page * PAGE, found.length)) }} of {{ count(found.length) }}</span>
        <div class="flex gap-1">
          <Button
            variant="outline"
            size="icon-sm"
            aria-label="Previous page"
            :disabled="page === 1"
            @click="setQuery({ page: page > 2 ? String(page - 1) : undefined })"
            ><ChevronLeft
          /></Button>
          <Button variant="outline" size="icon-sm" aria-label="Next page" :disabled="page === pages" @click="setQuery({ page: String(page + 1) })"
            ><ChevronRight
          /></Button>
        </div>
      </div>
    </main>
  </div>
</template>
