<script setup lang="ts">
/** One recording in the Studio's panes: what ran on the left, what it set off on the right */
import { computed, nextTick, onMounted, ref, useTemplateRef, watch } from "vue";
import { useRoute, useRouter } from "vue-router";
import { useHead } from "@unhead/vue";
import { useRafFn } from "@vueuse/core";
import { PhDatabase, PhDevices, PhFlask, PhListMagnifyingGlass, PhMonitorPlay, PhTerminalWindow } from "@phosphor-icons/vue";
import { ArrowUpRight, Check, ChevronLeft, ChevronRight, Download, Link2, Play, Square } from "lucide-vue-next";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { Separator } from "@/components/ui/separator";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import Pane from "@/components/workbench/Pane.vue";
import EventReplay from "@/components/labs/EventReplay.vue";
import LabCommand from "@/components/labs/LabCommand.vue";
import LabPlayer from "@/components/labs/LabPlayer.vue";
import RuleHitRow from "@/components/labs/RuleHitRow.vue";
import RunConditions from "@/components/labs/RunConditions.vue";
import SystemIcon from "@/components/labs/SystemIcon.vue";
import {
  attackUrl,
  clock,
  currentMoment,
  eventCues,
  eventRows,
  exitText,
  filmOf,
  filterTests,
  invokeAtomic,
  joinLines,
  loadLabsIndex,
  loadLabsSetups,
  loadLabsTechnique,
  logName,
  mainRun,
  matchTimeline,
  platformName,
  fileSize,
  rawEventsUrl,
  runLogUrl,
  replayLink,
  runMatrix,
  runOn,
  sentenceCase,
  shellName,
  systemName,
  techniqueOf,
  type LabsIndex,
  type LabsSetups,
  type LabsTechnique,
  type RuleHit,
} from "@/lib/labs";
import type { AtomicNeeds } from "@/lib/lab/atomic";
import { LEVELS } from "@/lib/ruleLevels";

const route = useRoute();
const router = useRouter();
const id = computed(() => (typeof route.query.test === "string" ? route.query.test : ""));
const index = ref<LabsIndex>();
const technique = ref<LabsTechnique>();
const setups = ref<LabsSetups>();
const error = ref<string>();
const time = ref(0);
const showBeside = ref(false);
const openRule = ref<string>();
const player = useTemplateRef<InstanceType<typeof LabPlayer>>("player");
const copied = ref(false);

const test = computed(() => technique.value?.tests[id.value]);
/** The run chosen above the page or in the table of systems. The address keeps it */
const picked = computed(() => (test.value && typeof route.query.on === "string" ? runOn(test.value, route.query.on) : undefined));
const pick = (on: string) => router.replace(replayLink(id.value, on));
const run = computed(() => picked.value ?? (test.value && mainRun(test.value)));
const clip = computed(() => test.value && filmOf(test.value, run.value));
const moment = computed(() => currentMoment(time.value, clip.value?.moments ?? []));
/** Runs with other logging on the same system keep the film where it is */
watch(
  () => clip.value?.file,
  () => (time.value = 0),
);
const severity = (h: RuleHit) => LEVELS.indexOf(technique.value!.rules[h.id].level);
const platform = computed(() => (run.value && setups.value?.systems[run.value.system]?.platform) ?? test.value?.platform);
/** Matched on the platform of the run on show */
const isHere = (h: RuleHit) => (h.on ?? test.value?.platform) === platform.value;
const caused = computed(() =>
  (test.value?.rules.filter((h) => h.caused) ?? []).sort((a, b) => Number(isHere(b)) - Number(isHere(a)) || severity(b) - severity(a)),
);
const beside = computed(() => test.value?.rules.filter((h) => !h.caused) ?? []);
const marks = computed(() => matchTimeline(caused.value.filter(isHere)));
const offsets = computed(() => {
  const seen = new Map<string, number[]>();
  for (const m of marks.value) seen.set(m.rule, [...(seen.get(m.rule) ?? []), m.offset]);
  return seen;
});
// A single instant still needs an axis
const span = computed(() => (marks.value.length ? Math.max(1, marks.value.at(-1)!.offset) : undefined));

const systems = computed(() => (test.value && setups.value ? runMatrix(test.value, setups.value).systems : []));
const ranOn = computed(() => systems.value.filter((s) => s.recorded));
const definition = computed(
  () => `https://github.com/redcanaryco/atomic-red-team/blob/${index.value?.atomics}/atomics/${technique.value?.id}/${technique.value?.id}.yaml`,
);
/** The counts per log are of the main run alone */
const counts = computed(() => (run.value === (test.value && mainRun(test.value)) ? Object.entries(test.value?.counts ?? {}).sort((a, b) => b[1] - a[1]) : []));
const logged = computed(() => counts.value.reduce((sum, [, n]) => sum + n, 0) || run.value?.events);
const shade = (i: number) => Math.max(0.2, 0.95 - i * 0.22);
/** What the detections matched, or what else did when the test has none */
const rows = computed(() => {
  const here = caused.value.filter(isHere);
  return technique.value ? eventRows(here.length ? here : beside.value.filter(isHere), technique.value.events) : [];
});
/** The film was made in a run of its own, so the events start at its first moment and keep the spacing of their own run */
const cues = computed(() => {
  const film = clip.value;
  if (film) return eventCues(rows.value, Math.min(film.moments[0]?.at ?? 1, film.seconds / 2), film.seconds - 0.5);
  return eventCues(rows.value, 0.3, Math.min(26, 0.3 + rows.value.length * 1.6));
});
/** Without a film the events play by themselves */
const alone = ref<number>();
const { pause: stopAlone, resume: startAlone } = useRafFn(
  ({ delta }) => {
    alone.value = (alone.value ?? 0) + delta / 1000;
    if (alone.value > cues.value.at(-1)! + 1.6) stopEvents();
  },
  { immediate: false },
);
function stopEvents() {
  stopAlone();
  alone.value = undefined;
}
function toggleEvents() {
  if (alone.value !== undefined) return stopEvents();
  alone.value = 0;
  startAlone();
}
/** Undefined before and after a replay, when every event shows */
const playhead = computed(() => (clip.value ? (time.value > 0 && time.value < clip.value.seconds - 0.1 ? time.value : undefined) : alone.value));
const reached = (delay: number) => (playhead.value === undefined ? rows.value.length : cues.value.filter((at) => at + delay <= playhead.value!).length);
const shown = computed(() => reached(0));
const answered = computed(() => (clip.value && !player.value?.playing ? shown.value : reached(0.35)));
function openFromEvent(rule: string) {
  if (!caused.value.some((h) => h.id === rule)) showBeside.value = true;
  void showRule(rule);
}
function downloadEvents() {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(
    new Blob(
      [
        JSON.stringify(
          rows.value.map((r) => r.event),
          null,
          2,
        ),
      ],
      { type: "application/json" },
    ),
  );
  link.download = `${id.value}.json`;
  link.click();
  // Revoked at once, the file can be gone before the browser reads it
  setTimeout(() => URL.revokeObjectURL(link.href), 10_000);
}

/** Prerequisites and cleanup come from Atomic Red Team's own file, as Labs does not keep them */
const needs = ref<AtomicNeeds>();
watch([() => test.value?.guid, () => index.value?.atomics], async ([guid, commit]) => {
  needs.value = undefined;
  if (!guid || !commit || !technique.value) return;
  try {
    const [{ atomicNeeds, atomicUrl }] = [await import("@/lib/lab/atomic")];
    const res = await fetch(atomicUrl(technique.value.id, commit));
    const found = res.ok ? atomicNeeds(await res.text(), guid) : undefined;
    if (test.value?.guid === guid) needs.value = found;
  } catch {
    // The command to run the test stands without them
  }
});
const invoke = computed(() => invokeAtomic(technique.value!.id, test.value!.guid, needs.value));
/** Platforms the test is not for, with this technique's tests that are */
const elsewhere = computed(() => {
  const others = new Map<string, number>();
  for (const t of index.value?.tests ?? [])
    if (techniqueOf(t.id) === technique.value?.id && !test.value?.platforms.includes(t.platform)) others.set(t.platform, (others.get(t.platform) ?? 0) + 1);
  return [...others];
});
/** Three lines on a wide page */
const long = computed(() => description.value.length > 330);
const wholeText = ref(false);
const description = computed(() => joinLines(test.value?.description ?? ""));

// Previous and next follow the order of the list
const ordered = computed(() => (index.value ? filterTests(index.value, {}) : []));
const place = computed(() => ordered.value.findIndex((t) => t.id === id.value));
const previous = computed(() => (place.value > 0 ? ordered.value[place.value - 1] : undefined));
const next = computed(() => (place.value >= 0 ? ordered.value[place.value + 1] : undefined));

useHead({
  title: computed(() => (test.value ? `${test.value.name} | Labs` : "Labs | detection.studio")),
  meta: [{ name: "robots", content: "noindex" }],
});

async function load() {
  const wanted = id.value;
  error.value = undefined;
  technique.value = undefined;
  openRule.value = undefined;
  wholeText.value = false;
  stopEvents();
  time.value = 0;
  const name = techniqueOf(wanted);
  if (!name) {
    error.value = "This link names no recording.";
    return;
  }
  try {
    // Both at once, but the index decides whether the test exists
    const loading = Promise.all([loadLabsTechnique(name), loadLabsSetups()]);
    loading.catch(() => {});
    const all = await loadLabsIndex();
    if (wanted !== id.value) return;
    index.value = all;
    if (!all.tests.some((t) => t.id === wanted)) {
      error.value = `There is no recording of ${wanted}.`;
      return;
    }
    const [one, known] = await loading;
    if (wanted !== id.value) return;
    setups.value = known;
    technique.value = one;
    // Closed beside the test's own detections, which come first
    showBeside.value = !caused.value.length && beside.value.length <= 40;
  } catch (e) {
    if (wanted === id.value) error.value = e instanceof Error ? e.message : "The recording did not load.";
  }
}

async function showRule(rule: string | undefined) {
  openRule.value = rule;
  if (!rule) return;
  await nextTick();
  document.querySelector(`[data-rule="${rule}"]`)?.scrollIntoView({ block: "nearest", behavior: "smooth" });
}

// The film can be out of sight, on a phone above all
function seek(seconds: number) {
  player.value?.seek(seconds);
  document.querySelector('[data-test-id="lab-player"]')?.scrollIntoView({ block: "nearest", behavior: "smooth" });
}

async function copyLink() {
  await navigator.clipboard.writeText(window.location.href);
  copied.value = true;
  setTimeout(() => (copied.value = false), 1500);
}

onMounted(load);
watch(id, () => route.path === "/labs/replay" && load());
</script>

<template>
  <div class="flex w-full max-w-full flex-col bg-(--chassis)">
    <header class="flex h-14 shrink-0 items-center gap-3 px-4">
      <SidebarTrigger />
      <Separator class="h-4!" orientation="vertical" />
      <nav class="flex min-w-0 items-center gap-1.5 text-sm" aria-label="Breadcrumb">
        <router-link to="/labs" class="text-muted-foreground hover:text-foreground">Labs</router-link>
        <ChevronRight class="size-3.5 shrink-0 text-muted-foreground" />
        <span class="truncate font-semibold">{{ id }}</span>
      </nav>
      <div class="ml-auto flex items-center gap-1">
        <Button as-child variant="ghost" size="icon-sm" :class="!previous && 'pointer-events-none opacity-50'">
          <router-link :to="previous ? replayLink(previous.id) : '/labs'" :aria-disabled="!previous" aria-label="Previous recording"
            ><ChevronLeft
          /></router-link>
        </Button>
        <Button as-child variant="ghost" size="icon-sm" :class="!next && 'pointer-events-none opacity-50'">
          <router-link :to="next ? replayLink(next.id) : '/labs'" :aria-disabled="!next" aria-label="Next recording"><ChevronRight /></router-link>
        </Button>
        <Button variant="secondary" size="sm" @click="copyLink"
          ><Check v-if="copied" /><Link2 v-else /><span class="max-sm:sr-only">{{ copied ? "Copied" : "Copy link" }}</span></Button
        >
      </div>
    </header>

    <div v-if="error" class="mx-auto mt-10 max-w-md px-4 text-center text-sm">
      <p>{{ error }}</p>
      <Button as-child class="mt-4" size="sm" variant="outline"><router-link to="/labs">All recordings</router-link></Button>
    </div>

    <template v-else-if="test && technique && index && setups">
      <div class="lab-page w-full px-3 pb-8">
        <div class="px-1 pt-1 pb-5">
          <h1 class="max-w-4xl text-xl leading-tight font-semibold tracking-tight text-balance">{{ test.name }}</h1>
          <div v-if="ranOn.length > 1" class="mt-3 flex flex-wrap gap-1.5" role="group" aria-label="System" data-test-id="lab-systems">
            <button
              v-for="s in ranOn"
              :key="s.id"
              type="button"
              class="flex h-9 items-center gap-2 rounded-md border px-3 text-sm pointer-coarse:h-10"
              :class="s.id === run?.system ? 'border-primary bg-primary/15 font-medium' : 'bg-card hover:bg-accent'"
              :aria-pressed="s.id === run?.system"
              @click="pick(s.id)"
            >
              <SystemIcon :platform="s.platform" :kind="s.kind" class="size-4.5!" />{{ s.name }}
            </button>
          </div>
          <p class="mt-3 flex flex-wrap items-center gap-x-5 gap-y-1 text-sm text-muted-foreground">
            <span v-if="ranOn.length < 2" class="flex items-center gap-1.5 font-medium text-foreground"
              ><SystemIcon :platform="run ? setups.systems[run.system].platform : test.platform" />{{
                run ? setups.systems[run.system].name : systemName(test.system ?? clip?.system, test.platform)
              }}</span
            >
            <a :href="attackUrl(technique.id)" target="_blank" rel="noopener" class="hover:text-foreground hover:underline"
              >{{ technique.id }} {{ technique.name }}</a
            >
            <span>{{ technique.tactics.map(sentenceCase).join(", ") }}</span>
            <span>{{ shellName(test.shell) }}{{ test.admin ? (test.platform === "windows" ? " as administrator" : " as root") : "" }}</span>
            <span v-if="run" class="tabular-nums" :class="run.exit ? 'font-medium text-orange-700 dark:text-orange-400' : ''">{{ exitText(run.exit) }}</span>
          </p>
          <template v-if="description">
            <p class="mt-3 max-w-3xl text-sm leading-relaxed whitespace-pre-line [overflow-wrap:anywhere]" :class="long && !wholeText ? 'line-clamp-3' : ''">
              {{ description }}
            </p>
            <button v-if="long" type="button" class="mt-1 text-sm text-primary hover:underline" :aria-expanded="wholeText" @click="wholeText = !wholeText">
              {{ wholeText ? "Less" : "More" }}
            </button>
          </template>
        </div>

        <div class="lab-columns" :class="{ 'has-film': clip, 'is-long': !clip && caused.length > 8 }">
          <div class="lab-column">
            <template v-if="clip">
              <Pane id="film" title="Replay" :icon="PhMonitorPlay">
                <template #actions
                  ><span class="truncate pr-3 text-xs text-muted-foreground" data-test-id="lab-film-system"
                    >Separate run on {{ setups.systems[clip.system]?.name ?? systemName(clip.system, test.platform) }}, exit code {{ clip.exit }}</span
                  ></template
                >
                <LabPlayer ref="player" :key="clip.file" v-model:time="time" class="min-w-0" :test="id" :name="test.name" :clip="clip" />
                <ol v-if="clip.moments.length" class="border-t p-2 text-sm" data-pane="moments" aria-label="Moments">
                  <li v-for="(m, i) in clip.moments" :key="m.at">
                    <button
                      type="button"
                      class="flex w-full items-baseline gap-3 rounded-md px-2 py-1.5 pointer-coarse:py-2.5 text-left"
                      :class="i === moment ? 'bg-primary/15' : 'text-muted-foreground hover:bg-muted/70 hover:text-foreground'"
                      :aria-current="i === moment ? 'step' : undefined"
                      @click="seek(m.at)"
                    >
                      <span class="w-9 shrink-0 tabular-nums">{{ clock(m.at) }}</span>
                      <span class="min-w-0 leading-snug [overflow-wrap:anywhere]">{{ m.text }}</span>
                    </button>
                  </li>
                </ol>
              </Pane>
            </template>
            <Pane id="command" title="Command" :icon="PhTerminalWindow">
              <LabCommand class="mx-4 mb-4 max-h-96 rounded-md" :code="clip?.command ?? test.command" :shell="test.shell" />
            </Pane>
            <Pane v-if="run" id="runs" class="lab-late" title="Systems" :icon="PhDevices">
              <template #actions
                ><span class="pr-3 text-xs text-muted-foreground tabular-nums"
                  >{{ systems.filter((s) => s.recorded).length }} of {{ systems.length }} tested</span
                ></template
              >
              <RunConditions :test="test" :setups="setups" :run="run" @pick="(r) => pick(`${r.system}:${r.logging}`)" />
            </Pane>
          </div>
          <div class="lab-column">
            <Pane id="detections" title="Detections" :icon="PhListMagnifyingGlass">
              <template #bar
                ><span v-if="caused.length" class="tabular-nums">{{ caused.length }}</span></template
              >
              <template v-if="span" #actions>
                <span class="mr-4 flex w-22 justify-between text-xs tabular-nums"
                  ><span>0 s</span><span>{{ span < 10 ? span.toFixed(1) : Math.round(span) }} s</span></span
                >
              </template>
              <div class="pb-2 text-sm">
                <template v-if="caused.length">
                  <ul>
                    <RuleHitRow
                      v-for="h in caused"
                      :key="`${id}-${h.id}`"
                      :open="openRule === h.id"
                      :test="id"
                      :detail="test"
                      :picked="picked"
                      :elsewhere="isHere(h) ? undefined : (h.on ?? test.platform)"
                      :hit="h"
                      :rule="technique.rules[h.id]"
                      :event="technique.events[h.event]"
                      :sigma="index.sigma"
                      :offsets="offsets.get(h.id)"
                      :span="span"
                      @update:open="(o) => showRule(o ? h.id : undefined)"
                    />
                  </ul>
                </template>
                <div v-if="beside.length" :class="caused.length ? 'mt-2 border-t pt-1' : ''">
                  <button
                    type="button"
                    class="flex w-full items-center gap-2 px-4 py-2 text-left"
                    :aria-expanded="showBeside"
                    @click="showBeside = !showBeside"
                  >
                    <ChevronRight class="size-3.5 shrink-0 text-muted-foreground transition-transform duration-150" :class="showBeside && 'rotate-90'" />
                    <span class="font-semibold">Background activity</span>
                    <span class="ml-auto text-muted-foreground tabular-nums">{{ beside.length }}</span>
                  </button>
                  <ul v-if="showBeside">
                    <RuleHitRow
                      v-for="h in beside"
                      :key="`${id}-${h.id}`"
                      quiet
                      :open="openRule === h.id"
                      :test="id"
                      :detail="test"
                      :picked="picked"
                      :elsewhere="isHere(h) ? undefined : (h.on ?? test.platform)"
                      :hit="h"
                      :rule="technique.rules[h.id]"
                      :event="technique.events[h.event]"
                      :sigma="index.sigma"
                      @update:open="(o) => showRule(o ? h.id : undefined)"
                    />
                  </ul>
                </div>
              </div>
            </Pane>
            <div class="lab-pair">
              <Pane id="logs" title="Events" :icon="PhDatabase">
                <template #actions
                  ><span class="pr-3 text-xs text-muted-foreground tabular-nums">{{
                    playhead === undefined ? (logged ? `${logged.toLocaleString("en-GB")} logged` : "") : `${shown} of ${rows.length}`
                  }}</span>
                  <Button v-if="rows.length && !clip" size="sm" variant="secondary" class="mr-2 h-7" @click="toggleEvents"
                    ><Square v-if="alone !== undefined" /><Play v-else />{{ alone === undefined ? "Play" : "Stop" }}</Button
                  ></template
                >
                <EventReplay
                  v-if="rows.length"
                  :key="id"
                  :rows="rows"
                  :rules="technique.rules"
                  :playing="playhead !== undefined"
                  :shown="shown"
                  :answered="answered"
                  @rule="openFromEvent"
                />
                <div class="px-4 pb-4 text-sm" :class="rows.length ? 'pt-4' : ''">
                  <template v-if="counts.length">
                    <div class="flex h-2 gap-px overflow-hidden rounded-full" aria-hidden="true">
                      <div
                        v-for="([log, n], i) in counts"
                        :key="log"
                        class="min-w-1 bg-primary"
                        :style="{ flexGrow: n, opacity: shade(i) }"
                        :title="`${logName(log)}, ${n}`"
                      />
                    </div>
                    <p class="mt-2 mb-4 flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted-foreground tabular-nums">
                      <span v-for="([log, n], i) in counts.slice(0, 4)" :key="log" class="flex items-center gap-1.5"
                        ><span class="size-2 rounded-[2px] bg-primary" :style="{ opacity: shade(i) }" />{{ logName(log) }} {{ n.toLocaleString("en-GB") }}</span
                      >
                      <span v-if="counts.length > 4">{{ counts.length - 4 }} more</span>
                    </p>
                  </template>
                  <div class="flex flex-wrap items-center gap-2">
                    <Button v-if="rows.length" size="sm" @click="downloadEvents"
                      ><Download />{{ rows.length === 1 ? "1 event" : `${rows.length} events` }}, JSON</Button
                    >
                    <Button v-if="run?.log" as-child size="sm" variant="secondary"
                      ><a :href="runLogUrl(id, run)" download
                        ><Download />Full log, {{ run.log.events.toLocaleString("en-GB") }} events, {{ fileSize(run.log.bytes) }}</a
                      ></Button
                    >
                    <Button v-else as-child size="sm" variant="ghost"
                      ><a :href="rawEventsUrl(technique.id)" target="_blank" rel="noopener">Raw on GitHub<ArrowUpRight /></a
                    ></Button>
                  </div>
                </div>
              </Pane>

              <Pane id="details" title="Reproduce" :icon="PhFlask">
                <div class="px-4 pb-4 text-sm">
                  <LabCommand class="mb-4 max-h-72 rounded-md" :code="invoke" shell="powershell" />
                  <dl class="lab-facts">
                    <dt>Platforms</dt>
                    <dd class="flex flex-wrap gap-x-4 gap-y-1">
                      <span v-for="p in test.platforms" :key="p" class="flex items-center gap-1.5"><SystemIcon :platform="p" />{{ platformName(p) }}</span>
                      <router-link
                        v-for="[p, n] in elsewhere"
                        :key="p"
                        :to="{ path: '/labs', query: { q: technique.id, platform: p } }"
                        class="flex items-center gap-1.5 text-muted-foreground hover:text-foreground hover:underline"
                        ><SystemIcon :platform="p" />{{ platformName(p) }}, {{ n === 1 ? "1 other test" : `${n} other tests` }}</router-link
                      >
                    </dd>
                    <template v-if="needs?.needs.length">
                      <dt>Needs</dt>
                      <dd>
                        <ul class="space-y-1">
                          <li v-for="n in needs.needs" :key="n" class="[overflow-wrap:anywhere]">{{ n }}</li>
                        </ul>
                      </dd>
                    </template>
                    <dt>Tools</dt>
                    <dd class="flex flex-wrap gap-x-4 gap-y-1">
                      <a
                        href="https://github.com/redcanaryco/invoke-atomicredteam/wiki/Installing-Invoke-AtomicRedTeam"
                        target="_blank"
                        rel="noopener"
                        class="text-primary hover:underline"
                        >Invoke-AtomicRedTeam</a
                      >
                      <a :href="definition" target="_blank" rel="noopener" class="text-primary hover:underline">Test definition</a>
                    </dd>
                  </dl>
                </div>
              </Pane>
            </div>
          </div>
        </div>
      </div>
    </template>

    <div v-else class="grid gap-3 px-3 pt-1 lg:grid-cols-[minmax(0,7fr)_minmax(0,5fr)]" aria-hidden="true">
      <Skeleton class="h-[32rem] rounded-lg" /><Skeleton class="h-96 rounded-lg" />
    </div>
  </div>
</template>

<style>
/* The Studio's panes with more room, as this page scrolls */
.lab-page .pane {
  height: auto;
  border-radius: 8px;
  box-shadow: 0 1px 3px oklch(0.3 0.05 281 / 0.12);
}
/* Shades set the cards apart in the dark, where a shadow does not show */
.dark .lab-page .pane {
  --background: oklch(0.185 0.021 281);
  box-shadow: inset 0 1px 0 oklch(1 0 0 / 0.05);
}
.lab-page .pane::before {
  display: none;
}
.lab-page .pane > .pane-bar {
  height: 44px;
  gap: 10px;
  border-bottom: 0;
  background: none;
  padding: 0 4px 0 16px;
  font-size: 14px;
}
.lab-page .pane-bar h2 {
  color: var(--foreground);
}
.lab-page .pane-icon {
  width: 18px;
  height: 18px;
}
/* Code stands out from the card it sits in */
.lab-page {
  --code-tab: oklch(0.955 0.013 281);
}
.dark .lab-page {
  --code-tab: oklch(0.255 0.036 281);
}
.lab-page .lab-code {
  border-color: color-mix(in oklab, var(--foreground) 14%, transparent);
}
.lab-page .lab-code .prism-code-editor {
  /* The current line means nothing in a command that cannot be edited */
  --pce-bg-highlight: transparent;
  background: transparent;
}
.lab-facts {
  display: grid;
  grid-template-columns: 5.5rem minmax(0, 1fr);
  gap: 6px 12px;
}
.lab-facts dt {
  color: var(--muted-foreground);
}
.lab-columns,
.lab-column,
.lab-pair {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  align-items: start;
  gap: 12px;
}

/* In one column the detections come before the systems and details */
@media (max-width: 1023px) {
  .lab-column {
    display: contents;
  }
  .lab-late {
    order: 1;
  }
}
@media (min-width: 1024px) {
  .lab-columns {
    grid-template-columns: minmax(0, 5fr) minmax(0, 7fr);
  }
  .lab-columns.has-film {
    grid-template-columns: minmax(0, 7fr) minmax(0, 5fr);
  }
  /* A long list of detections has its column to itself, and the details go under the systems */
  .lab-columns.is-long {
    grid-template-rows: auto auto 1fr;
  }
  .is-long .lab-column {
    display: contents;
  }
  .is-long .lab-column > * {
    grid-column: 1;
  }
  .is-long .lab-column > [data-pane="detections"] {
    grid-area: 1 / 2 / -1;
  }
}
</style>
