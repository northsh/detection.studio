<script setup lang="ts">
/** One recording: the clip or the command on the left, its moments, matching rules, logs and details on the right. */
import { computed, nextTick, onMounted, ref, useTemplateRef, watch } from "vue";
import { useRoute } from "vue-router";
import { useHead } from "@unhead/vue";
import { ArrowUpRight, Check, ChevronLeft, ChevronRight, CircleCheck, CircleX, Link2, ShieldAlert, SquareTerminal } from "lucide-vue-next";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { Separator } from "@/components/ui/separator";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import LabPlayer from "@/components/labs/LabPlayer.vue";
import MatchTimeline from "@/components/labs/MatchTimeline.vue";
import RuleHitRow from "@/components/labs/RuleHitRow.vue";
import RunConditions from "@/components/labs/RunConditions.vue";
import SystemIcon from "@/components/labs/SystemIcon.vue";
import RuleGroupIcon from "@/components/sigma/RuleGroupIcon.vue";
import {
  attackUrl,
  clock,
  currentMoment,
  filterTests,
  loadLabsIndex,
  loadLabsSetups,
  loadLabsTechnique,
  logName,
  mainRun,
  replayLink,
  sentenceCase,
  shellName,
  systemName,
  techniqueOf,
  type LabsIndex,
  type LabsRun,
  type LabsSetups,
  type LabsTechnique,
} from "@/lib/labs";

const route = useRoute();
const id = computed(() => (typeof route.query.test === "string" ? route.query.test : ""));
const index = ref<LabsIndex>();
const technique = ref<LabsTechnique>();
const setups = ref<LabsSetups>();
/** The run chosen in the table of systems */
const picked = ref<LabsRun>();
const error = ref<string>();
const time = ref(0);
const tab = ref("rules");
const openRule = ref<string>();
const player = useTemplateRef<InstanceType<typeof LabPlayer>>("player");
const panel = useTemplateRef<HTMLElement>("panel");
const copied = ref(false);

const test = computed(() => technique.value?.tests[id.value]);
const clip = computed(() => test.value?.clip);
const moment = computed(() => currentMoment(time.value, clip.value?.moments ?? []));
const run = computed(() => picked.value ?? (test.value && mainRun(test.value)));
const caused = computed(() => test.value?.rules.filter((h) => h.caused) ?? []);
const beside = computed(() => test.value?.rules.filter((h) => !h.caused) ?? []);
const definition = computed(
  () => `https://github.com/redcanaryco/atomic-red-team/blob/${index.value?.atomics}/atomics/${technique.value?.id}/${technique.value?.id}.yaml`,
);
const counts = computed(() => Object.entries(test.value?.counts ?? {}).sort((a, b) => b[1] - a[1]));
const most = computed(() => counts.value[0]?.[1] ?? 1);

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
  picked.value = undefined;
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
    tab.value = one.tests[wanted].clip?.moments.length ? "moments" : "rules";
  } catch (e) {
    if (wanted === id.value) error.value = e instanceof Error ? e.message : "The recording did not load.";
  }
}

async function showRule(rule: string) {
  tab.value = "rules";
  openRule.value = rule;
  await nextTick();
  panel.value?.querySelector(`[data-rule="${rule}"]`)?.scrollIntoView({ block: "nearest", behavior: "smooth" });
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
  <div class="flex min-h-screen w-full flex-col">
    <header class="flex h-14 shrink-0 items-center gap-3 px-4">
      <SidebarTrigger />
      <Separator class="h-4!" orientation="vertical" />
      <nav class="flex min-w-0 items-center gap-1.5 text-sm" aria-label="Breadcrumb">
        <router-link to="/labs" class="text-muted-foreground hover:text-foreground">Labs</router-link>
        <ChevronRight class="size-3.5 shrink-0 text-muted-foreground" />
        <span class="truncate font-semibold">{{ id }}</span>
      </nav>
      <div class="ml-auto flex items-center gap-1">
        <Button variant="ghost" size="sm" @click="copyLink"
          ><Check v-if="copied" /><Link2 v-else /><span class="max-sm:sr-only">{{ copied ? "Copied" : "Copy link" }}</span></Button
        >
        <Button as-child variant="outline" size="icon-sm" :class="!previous && 'pointer-events-none opacity-50'">
          <router-link :to="previous ? replayLink(previous.id) : '/labs'" :aria-disabled="!previous" aria-label="Previous recording"
            ><ChevronLeft
          /></router-link>
        </Button>
        <Button as-child variant="outline" size="icon-sm" :class="!next && 'pointer-events-none opacity-50'">
          <router-link :to="next ? replayLink(next.id) : '/labs'" :aria-disabled="!next" aria-label="Next recording"><ChevronRight /></router-link>
        </Button>
      </div>
    </header>

    <main class="w-full px-4 pb-10">
      <div v-if="error" class="mx-auto mt-10 max-w-md text-center text-sm">
        <p>{{ error }}</p>
        <Button as-child class="mt-4" size="sm" variant="outline"><router-link to="/labs">All recordings</router-link></Button>
      </div>

      <template v-else-if="test && technique && index && setups">
        <h1 class="text-xl font-semibold tracking-tight text-balance">{{ test.name }}</h1>
        <dl class="mt-2.5 flex flex-wrap items-center gap-x-5 gap-y-2 text-sm [&_dd]:flex [&_dd]:items-center [&_dd]:gap-1.5 [&_dt]:sr-only">
          <dt>Technique</dt>
          <dd>
            <a :href="attackUrl(technique.id)" target="_blank" rel="noopener" class="underline decoration-border underline-offset-4 hover:decoration-foreground"
              >{{ technique.id }} {{ technique.name }}</a
            >
          </dd>
          <template v-if="technique.tactics.length">
            <dt>Tactics</dt>
            <dd v-for="t in technique.tactics" :key="t"><RuleGroupIcon :icon="{ kind: 'tactic', name: t }" />{{ sentenceCase(t) }}</dd>
          </template>
          <dt>System</dt>
          <dd>
            <SystemIcon :platform="test.platform" class="text-muted-foreground" />{{
              run ? setups.systems[run.system].name : systemName(test.system ?? clip?.system, test.platform)
            }}
          </dd>
          <dt>Shell</dt>
          <dd><SquareTerminal class="size-4 text-muted-foreground" />{{ shellName(test.shell) }}</dd>
          <template v-if="test.admin">
            <dt>Rights</dt>
            <dd><ShieldAlert class="size-4 text-muted-foreground" />{{ test.platform === "linux" ? "Root" : "Administrator" }}</dd>
          </template>
          <template v-if="run">
            <dt>Exit code</dt>
            <dd>
              <CircleCheck v-if="run.exit === 0" class="size-4 text-muted-foreground" /><CircleX
                v-else
                class="size-4 text-orange-600 dark:text-orange-400"
              />Exit code {{ run.exit }}
            </dd>
          </template>
        </dl>

        <div class="mt-4 grid grid-cols-[minmax(0,1fr)] items-start gap-4 lg:grid-cols-[minmax(0,3fr)_minmax(20rem,2fr)]">
          <div class="contents lg:block lg:space-y-4">
            <LabPlayer v-if="clip" ref="player" v-model:time="time" :test="id" :name="test.name" :clip="clip" />
            <section v-if="!clip?.moments.length" class="overflow-hidden rounded-lg border bg-card">
              <div class="flex items-center justify-between border-b px-4 py-2 text-xs text-muted-foreground">
                <span>Command, {{ shellName(test.shell) }}</span
                ><span v-if="!clip">No screen recording</span>
              </div>
              <pre class="max-h-[28rem] overflow-auto whitespace-pre-wrap break-words p-4 text-[13px] leading-relaxed">{{ clip?.command ?? test.command }}</pre>
            </section>

            <!-- On a phone the tabs come between the player and these -->
            <RunConditions v-if="run" class="order-last" :test="test" :setups="setups" :run="run" :definition="definition" @pick="(r) => (picked = r)" />
            <MatchTimeline class="order-last" :hits="test.rules" :rules="technique.rules" :selected="openRule" @select="showRule">
              {{ clip ? "From a separate run, so not in step with the clip" : "Counted from the first match" }}
            </MatchTimeline>
          </div>

          <section ref="panel" class="overflow-hidden rounded-lg border bg-card lg:sticky lg:top-4 lg:flex lg:max-h-[calc(100dvh-2rem)] lg:flex-col">
            <Tabs v-model="tab" class="min-h-0 gap-0 lg:flex lg:flex-1 lg:flex-col">
              <div class="border-b p-2">
                <TabsList class="w-full">
                  <TabsTrigger v-if="clip?.moments.length" value="moments">Moments</TabsTrigger>
                  <TabsTrigger value="rules"
                    >Rules<span v-if="caused.length" class="tabular-nums text-muted-foreground">{{ caused.length }}</span></TabsTrigger
                  >
                  <TabsTrigger v-if="counts.length" value="logs">Logs</TabsTrigger>
                  <TabsTrigger value="details">Details</TabsTrigger>
                </TabsList>
              </div>

              <TabsContent v-if="clip?.moments.length" value="moments" class="min-h-0 overflow-y-auto p-2">
                <ol>
                  <li v-for="(m, i) in clip.moments" :key="m.at">
                    <button
                      type="button"
                      class="flex w-full gap-3 rounded-md px-2.5 py-2 text-left text-sm hover:bg-accent/60"
                      :class="i === moment ? 'bg-accent text-foreground' : 'text-muted-foreground'"
                      :aria-current="i === moment ? 'step' : undefined"
                      @click="player?.seek(m.at)"
                    >
                      <span class="w-9 shrink-0 text-right tabular-nums">{{ clock(m.at) }}</span>
                      <span class="leading-snug">{{ m.text }}</span>
                    </button>
                  </li>
                </ol>
              </TabsContent>

              <TabsContent value="rules" class="min-h-0 overflow-y-auto">
                <template
                  v-for="group in [
                    { title: 'Set off by this test', hits: caused },
                    { title: 'Matched something else in the recording', hits: beside },
                  ]"
                  :key="group.title"
                >
                  <template v-if="group.hits.length">
                    <h2 class="border-b bg-muted/50 px-4 py-1.5 text-xs font-medium text-muted-foreground">{{ group.title }}</h2>
                    <ul class="border-b last:border-b-0">
                      <RuleHitRow
                        v-for="h in group.hits"
                        :key="`${id}-${h.id}`"
                        :open="openRule === h.id"
                        :test="id"
                        :hit="h"
                        :rule="technique.rules[h.id]"
                        :event="technique.events[h.event]"
                        :sigma="index.sigma"
                        @update:open="(o) => (openRule = o ? h.id : undefined)"
                      />
                    </ul>
                  </template>
                </template>
              </TabsContent>

              <TabsContent v-if="counts.length" value="logs" class="min-h-0 overflow-y-auto p-4">
                <ul class="space-y-2">
                  <li v-for="[name, n] in counts" :key="name" class="text-sm">
                    <div class="flex justify-between gap-3">
                      <span class="flex items-center gap-2"><RuleGroupIcon :icon="{ kind: 'log', name }" />{{ logName(name) }}</span
                      ><span class="tabular-nums text-muted-foreground">{{ n.toLocaleString("en-GB") }}</span>
                    </div>
                    <div class="mt-1 h-1 rounded-full bg-muted">
                      <div class="h-full min-w-0.5 rounded-full bg-primary" :style="{ width: `${(n / most) * 100}%` }" />
                    </div>
                  </li>
                </ul>
              </TabsContent>

              <TabsContent value="details" class="min-h-0 space-y-4 overflow-y-auto p-4 text-sm">
                <p v-if="test.description" class="whitespace-pre-line break-words text-muted-foreground">{{ test.description }}</p>
                <div v-if="clip?.moments.length">
                  <h2 class="mb-1.5 text-xs font-medium text-muted-foreground">Command in the clip</h2>
                  <pre class="max-h-72 overflow-auto whitespace-pre-wrap break-words rounded-md border p-3 text-xs leading-relaxed">{{ clip.command }}</pre>
                </div>
                <dl class="grid grid-cols-[7rem_minmax(0,1fr)] gap-x-3 gap-y-1.5 [&_dt]:text-muted-foreground">
                  <dt>Shell</dt>
                  <dd>{{ shellName(test.shell) }}{{ test.admin ? ", as administrator or root" : "" }}</dd>
                  <template v-if="clip"
                    ><dt>Exit code</dt>
                    <dd>{{ clip.exit }} in the clip</dd></template
                  >
                </dl>
                <a :href="definition" target="_blank" rel="noopener" class="inline-flex items-center gap-1 underline underline-offset-4"
                  >Test definition in Atomic Red Team<ArrowUpRight class="size-3.5"
                /></a>
              </TabsContent>
            </Tabs>
          </section>
        </div>
      </template>

      <div v-else class="grid gap-4 lg:grid-cols-[minmax(0,3fr)_minmax(20rem,2fr)]" aria-hidden="true">
        <Skeleton class="aspect-[4/3] max-h-[70vh] w-full" /><Skeleton class="h-96 w-full" />
      </div>
    </main>
  </div>
</template>
