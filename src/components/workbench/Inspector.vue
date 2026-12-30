<script setup lang="ts">
/** The active rule beside everything the site knows: SigmaHQ's rules, Labs' recordings and the handbook */
import { computed } from "vue";
import { useRouter } from "vue-router";
import { useClipboard } from "@vueuse/core";
import { LoaderCircle } from "lucide-vue-next";
import { PhBookOpen, PhCheck, PhCopy, PhDatabase, PhFileText, PhGitDiff, PhListMagnifyingGlass, PhMonitorPlay, PhPlay, PhWarning } from "@phosphor-icons/vue";
import { toast } from "vue-sonner";
import LevelMark from "./LevelMark.vue";
import Rollout from "./Rollout.vue";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { replaceField, useInspector } from "@/composables/useInspector";
import { setPane } from "@/composables/useWorkbench";
import { logSections } from "@/docs/logSources";
import { ORDER } from "@/docs/nav";
import type { RecordedTest } from "@/lib/insights/recordings";
import { techniquesOf } from "@/lib/insights/recordings";
import { attackUrl, replayLink } from "@/lib/labs";
import { statusValues } from "@/lib/sigma/autocomplete/data";
import { LEVELS } from "@/lib/ruleLevels";
import { SigmaRule } from "@/lib/sigmaEdit";
import { useWorkspaceStore } from "@/stores/WorkspaceStore";

const router = useRouter();
const store = useWorkspaceStore();
const sigma = computed(() => store.currentWorkspace.sigmaStore());
const { file, text, rule, problem, comparison, comparisonError, recorded, running } = useInspector();

const techniques = computed(() => techniquesOf(rule.value?.tags));
const id = computed(() => (typeof rule.value?.id === "string" ? rule.value.id : ""));
const { copy, copied } = useClipboard({ source: id, legacy: true });
const logsource = computed(() =>
  Object.entries(rule.value?.logsource ?? {}).filter(([k, v]) => ["product", "category", "service"].includes(k) && typeof v === "string"),
);

const logs = computed(() => (rule.value ? logSections(rule.value) : []));

function edit(change: (content: string) => string) {
  if (!file.value) return;
  try {
    store.currentWorkspace.fileStore().updateFile(file.value.id, change(text.value));
  } catch (e) {
    toast.error("The rule was not changed", { description: e instanceof Error ? e.message : String(e) });
  }
}
const setKey = (key: "level" | "status", value: unknown) => edit((content) => SigmaRule.parse(content).set(key, String(value)).toString());

// ── Fields ──────────────────────────────────────────────────────
const fields = computed(() => {
  const outputs = new Map(sigma.value.siem_fields.map((f) => [f.field, f.outputs]));
  return (comparison.value?.fields ?? []).map((f) => ({
    ...f,
    output: outputs
      .get(f.field)
      ?.filter((o) => o !== f.field)
      .join(", "),
  }));
});
const unknown = computed(() => (comparison.value?.peers ? fields.value.filter((f) => !f.rules).length : 0));
const most = computed(() => Math.max(1, ...fields.value.map((f) => f.rules)));

// ── Recordings ──────────────────────────────────────────────────
const tests = computed(() => recorded.value?.tests ?? []);
const caught = computed(() => tests.value.filter((t) => t.matched.length).length);
const recordedSummary = computed(() => {
  if (running.value && !recorded.value) return "Running";
  if (!tests.value.length) return techniques.value.length ? "None recorded" : "No technique";
  return `Matches ${caught.value} of ${tests.value.length}`;
});
function load(test: RecordedTest) {
  store.currentWorkspace.dataStore().setCurrentDataFrame(test.events.map((e) => JSON.stringify(e)).join("\n"));
  setPane("data", true);
  toast.success(`Loaded ${test.events.length} recorded event${test.events.length === 1 ? "" : "s"}`, { description: `${test.test.id}: ${test.test.name}` });
}

// ── Handbook ────────────────────────────────────────────────────
const pages = computed(() => {
  const wanted = techniques.value;
  return ORDER.filter((p) => (p.frontmatter.attack ?? []).some((a: string) => wanted.some((t) => a === t || a.startsWith(`${t}.`) || t.startsWith(`${a}.`))));
});
const short = (value: string) => (value.length > 34 ? `${value.slice(0, 32)}…` : value);
</script>

<template>
  <div class="h-full min-h-0 overflow-y-auto" data-test-id="inspector">
    <p v-if="problem" class="flex gap-2 border-b px-3 py-2 text-xs">
      <PhWarning weight="fill" class="mt-px size-3.5 shrink-0 text-amber-600 dark:text-amber-400" /><span class="min-w-0 break-words">{{ problem }}</span>
    </p>
    <p v-if="!rule && !problem" class="px-3 py-4 text-xs text-muted-foreground">Open a Sigma rule to inspect it.</p>
    <template v-if="rule">
      <Rollout id="rule" title="Rule" :icon="PhFileText">
        <p class="text-sm leading-snug font-medium">{{ rule.title || file?.name }}</p>
        <dl class="mt-2 grid grid-cols-[4.5rem_minmax(0,1fr)] items-center gap-x-2 gap-y-1.5">
          <template
            v-for="[key, options] in [
              ['level', LEVELS],
              ['status', statusValues],
            ] as const"
            :key="key"
          >
            <dt class="text-muted-foreground capitalize">{{ key }}</dt>
            <dd>
              <Select :model-value="String(rule[key] ?? '')" @update:model-value="setKey(key, $event)">
                <SelectTrigger class="h-6! w-full gap-1.5 rounded-sm px-1.5 py-0 text-xs shadow-none" :aria-label="`Rule ${key}`">
                  <span class="flex items-center gap-1.5"
                    ><LevelMark v-if="key === 'level'" :level="String(rule.level ?? '')" /><SelectValue placeholder="Not set"
                  /></span>
                </SelectTrigger>
                <SelectContent
                  ><SelectItem v-for="o in options" :key="o" :value="o" class="text-xs">{{ o }}</SelectItem></SelectContent
                >
              </Select>
            </dd>
          </template>
          <template v-for="[key, value] in logsource" :key="key">
            <dt class="text-muted-foreground capitalize">{{ key }}</dt>
            <dd class="truncate">{{ value }}</dd>
          </template>
          <template v-if="logs.length">
            <dt class="self-start text-muted-foreground">Event</dt>
            <dd class="flex flex-wrap gap-x-2">
              <template v-for="l in logs" :key="l.url">
                <a
                  v-if="l.url.startsWith('https:')"
                  :href="l.url"
                  target="_blank"
                  rel="noopener"
                  class="underline decoration-border underline-offset-2 hover:decoration-current"
                  >{{ l.label }}</a
                >
                <router-link v-else :to="l.url" class="underline decoration-border underline-offset-2 hover:decoration-current">{{ l.label }}</router-link>
              </template>
            </dd>
          </template>
          <template v-if="techniques.length">
            <dt class="self-start text-muted-foreground">ATT&CK</dt>
            <dd class="flex flex-wrap gap-x-2">
              <a
                v-for="t in techniques"
                :key="t"
                :href="attackUrl(t)"
                target="_blank"
                rel="noopener"
                class="underline decoration-border underline-offset-2 hover:decoration-current"
                >{{ t }}</a
              >
            </dd>
          </template>
          <template v-if="id">
            <dt class="text-muted-foreground">ID</dt>
            <dd class="flex min-w-0 items-center">
              <span class="truncate" :title="id">{{ id }}</span>
              <button type="button" class="pane-button" title="Copy the ID" aria-label="Copy the rule ID" @click="copy()">
                <PhCheck v-if="copied" /><PhCopy v-else />
              </button>
            </dd>
          </template>
        </dl>
      </Rollout>

      <Rollout
        id="fields"
        title="Fields"
        :icon="PhListMagnifyingGlass"
        :summary="unknown ? `${unknown} unknown to SigmaHQ` : fields.length ? String(fields.length) : ''"
        :warn="!!unknown"
      >
        <p v-if="comparisonError" class="text-destructive">{{ comparisonError }}</p>
        <p v-else-if="!comparison" class="text-muted-foreground">
          {{
            rule.detection
              ? "Reading SigmaHQ's rules"
              : rule.correlation
                ? "A correlation reads its fields through other rules."
                : "The rule has no detection to compare."
          }}
        </p>
        <template v-else>
          <p class="mb-2 text-muted-foreground">
            <template v-if="comparison.peers">Use in the {{ comparison.peers.toLocaleString("en") }} SigmaHQ rules for this log source.</template>
            <template v-else>SigmaHQ has too few rules for this log source to compare with.</template>
          </p>
          <ul class="space-y-1.5">
            <li v-for="f in fields" :key="f.field">
              <div class="flex items-baseline gap-2">
                <code class="min-w-0 truncate" :title="f.field">{{ f.field }}</code>
                <span v-if="f.output" class="min-w-0 truncate text-muted-foreground" :title="`In the query: ${f.output}`"
                  >as <code>{{ f.output }}</code></span
                >
                <span
                  v-if="comparison.peers"
                  class="ml-auto shrink-0 tabular-nums"
                  :class="f.rules ? 'text-muted-foreground' : 'font-medium text-amber-700 dark:text-amber-400'"
                  >{{ f.rules || "unused" }}</span
                >
              </div>
              <div v-if="f.rules" class="mt-0.5 h-0.5 bg-muted">
                <div class="h-full bg-muted-foreground/60" :style="{ width: `${Math.max(1, (f.rules / most) * 100)}%` }" />
              </div>
              <button
                v-if="f.meant"
                type="button"
                class="mt-0.5 text-left font-medium text-primary underline-offset-2 hover:underline"
                @click="edit((c) => replaceField(c, f.field, f.meant!))"
              >
                Replace with {{ f.meant }}
              </button>
            </li>
          </ul>
        </template>
      </Rollout>

      <Rollout id="recordings" title="Attack recordings" :icon="PhMonitorPlay" :summary="recordedSummary" :warn="tests.length > 0 && !caught">
        <p v-if="recorded?.error" class="text-destructive">{{ recorded.error }}</p>
        <p v-else-if="!techniques.length" class="text-muted-foreground">
          Tag the rule with an ATT&CK technique, and it runs on what Labs recorded for that technique.
        </p>
        <p v-else-if="!recorded" class="flex items-center gap-1.5 text-muted-foreground">
          <LoaderCircle class="size-3 animate-spin" />Running the rule on Labs' recordings
        </p>
        <p v-else-if="!tests.length" class="text-muted-foreground">Labs holds no published events for {{ techniques.join(", ") }}.</p>
        <template v-else>
          <p class="mb-2 text-muted-foreground">{{ recorded.techniques.join(", ") }}</p>
          <ul class="-mx-1.5">
            <li v-for="t in tests.slice(0, 12)" :key="t.test.id" class="group flex items-center gap-2 rounded-sm px-1.5 py-1 hover:bg-muted/60">
              <span
                class="w-9 shrink-0 text-right tabular-nums"
                :class="t.matched.length ? 'font-semibold text-emerald-700 dark:text-emerald-400' : 'text-muted-foreground'"
                >{{ t.matched.length }}/{{ t.events.length }}</span
              >
              <Tooltip>
                <TooltipTrigger as-child
                  ><span class="min-w-0 flex-1 truncate">{{ t.test.name }}</span></TooltipTrigger
                >
                <TooltipContent side="left" class="max-w-72">
                  <p class="font-medium">{{ t.test.id }}</p>
                  <p>
                    {{ t.matched.length }} of {{ t.events.length }} recorded events match. Also caught by {{ t.caughtBy.slice(0, 3).join(", ")
                    }}<template v-if="t.caughtBy.length > 3"> and {{ t.caughtBy.length - 3 }} more</template>.
                  </p>
                </TooltipContent>
              </Tooltip>
              <button type="button" class="pane-button" title="Load its events as sample data" :aria-label="`Load the events of ${t.test.id}`" @click="load(t)">
                <PhDatabase />
              </button>
              <router-link :to="replayLink(t.test.id)" class="pane-button" title="Watch the recording" :aria-label="`Watch the recording of ${t.test.id}`"
                ><PhPlay
              /></router-link>
            </li>
          </ul>
          <p v-if="tests.length > 12" class="mt-1 text-muted-foreground">And {{ tests.length - 12 }} more tests in Labs.</p>
        </template>
      </Rollout>

      <Rollout
        id="similar"
        title="SigmaHQ rules like it"
        :icon="PhGitDiff"
        :summary="comparison?.upstream ? 'From SigmaHQ' : comparison ? String(comparison.similar.length || 'None') : ''"
      >
        <p v-if="comparison?.upstream" class="mb-2">
          Shares its ID with
          <router-link
            :to="{ path: '/browser', query: { ruleId: comparison.upstream.id } }"
            class="font-medium text-primary underline-offset-2 hover:underline"
            >{{ comparison.upstream.title }}</router-link
          >
        </p>
        <p v-if="comparison && !comparison.similar.length" class="text-muted-foreground">SigmaHQ's other rules look for different values.</p>
        <ul v-if="comparison" class="-mx-1.5">
          <li v-for="s in comparison.similar" :key="s.rule.path">
            <button
              type="button"
              class="flex w-full items-start gap-2 rounded-sm px-1.5 py-1 text-left hover:bg-muted/60"
              @click="router.push({ path: '/browser', query: { ruleId: s.rule.id || s.rule.path } })"
            >
              <LevelMark :level="s.rule.level" class="mt-0.5" />
              <span class="min-w-0 flex-1">
                <span class="block leading-snug">{{ s.rule.title }}</span>
                <span class="block truncate text-muted-foreground" :title="s.shared.join('\n')">{{ s.shared.slice(0, 3).map(short).join(", ") }}</span>
              </span>
              <span class="shrink-0 tabular-nums text-muted-foreground" title="Share of their values that the two rules have in common"
                >{{ Math.round(s.score * 100) }}%</span
              >
            </button>
          </li>
        </ul>
      </Rollout>

      <Rollout v-if="pages.length" id="handbook" title="Handbook" :icon="PhBookOpen" :summary="String(pages.length)">
        <ul class="space-y-1.5">
          <li v-for="p in pages" :key="p.path">
            <router-link :to="p.url" class="block hover:underline"
              ><span class="font-medium">{{ p.frontmatter.title }}</span></router-link
            >
            <p class="line-clamp-2 text-muted-foreground">{{ p.frontmatter.description }}</p>
          </li>
        </ul>
      </Rollout>
    </template>
  </div>
</template>
