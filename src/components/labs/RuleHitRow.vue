<script setup lang="ts">
/** One rule that matched: opens to the event it matched, with a button that takes both to the Studio. */
import { computed, ref } from "vue";
import { useRouter } from "vue-router";
import { ArrowUpRight, ChevronRight, LoaderCircle } from "lucide-vue-next";
import { toast } from "vue-sonner";
import { Button } from "@/components/ui/button";
import LevelMark from "@/components/workbench/LevelMark.vue";
import MatchTimeline from "./MatchTimeline.vue";
import SystemIcon from "./SystemIcon.vue";
import {
  eventFields,
  labsSeed,
  logName,
  logRun,
  platformName,
  rawUrl,
  ruleUrl,
  runLogUrl,
  type LabsDetail,
  type LabsEvent,
  type LabsRule,
  type LabsRun,
  type RuleHit,
} from "@/lib/labs";
import { loadRunLog } from "@/lib/runLog";
import { fetchRule } from "@/lib/githubRule";
import { useWorkspaceStore } from "@/stores/WorkspaceStore";
import { useSettingsStore } from "@/stores/SettingsStore";

const props = defineProps<{
  test: string;
  detail: LabsDetail;
  /** The run the reader chose, if any */
  picked?: LabsRun;
  /** The platform it matched on, when the page shows another */
  elsewhere?: string;
  hit: RuleHit;
  rule: LabsRule;
  event: LabsEvent;
  sigma: string;
  quiet?: boolean;
  offsets?: number[];
  span?: number;
}>();
const open = defineModel<boolean>("open", { default: false });
const router = useRouter();
const workspaces = useWorkspaceStore();
const settings = useSettingsStore();

const all = ref(false);
const showRule = ref(false);
const opening = ref(false);
const fields = computed(() => eventFields(props.event));
const shown = computed(() => (all.value ? fields.value : fields.value.filter((f) => f.first).slice(0, 8)));
const url = computed(() => ruleUrl(props.rule, props.sigma));

const copied = ref(false);
async function copyEvent() {
  await navigator.clipboard.writeText(JSON.stringify(props.event, null, 2));
  copied.value = true;
  setTimeout(() => (copied.value = false), 1500);
}

async function openInStudio() {
  opening.value = true;
  try {
    const yaml = props.rule.yaml ?? (await fetchRule(rawUrl(props.rule, props.sigma)));
    const event = JSON.stringify(props.event);
    const url = runLogUrl(props.test, logRun(props.detail, props.hit.id, props.picked));
    // In a run the reader chose, only what that machine logged
    const log = url ? { url, ...(!props.picked && { first: event }) } : undefined;
    const events = log && (await loadRunLog(log).catch(() => undefined));
    if (log && !events) toast.error("The whole log did not load. Opened with the matched event.");
    workspaces.workspaceFromExample(labsSeed(props.test, props.rule, yaml, events ?? event, settings.defaultSIEM, events ? log : undefined));
    await router.push("/");
  } catch (e) {
    toast.error(e instanceof Error ? e.message : "The rule did not load.");
  } finally {
    opening.value = false;
  }
}
</script>

<template>
  <li :data-rule="hit.id">
    <button
      type="button"
      class="mx-2 grid grid-cols-[0.875rem_0.875rem_minmax(0,1fr)_6rem] items-center gap-x-2.5 w-[calc(100%-1rem)] rounded-md px-2 py-2 text-left focus-visible:outline-1 focus-visible:-outline-offset-1 focus-visible:outline-primary"
      :class="open ? 'bg-primary/15' : 'hover:bg-muted/70'"
      :aria-expanded="open"
      @click="open = !open"
    >
      <ChevronRight class="size-3.5 text-muted-foreground transition-transform duration-150" :class="open && 'rotate-90'" />
      <LevelMark :level="rule.level" />
      <span class="leading-snug" :title="rule.title" :class="[!offsets?.length && 'col-span-2', quiet ? 'text-muted-foreground' : 'font-medium']">{{
        rule.title
      }}</span>
      <span class="col-span-2 col-start-3 row-start-2 flex gap-x-2.5 truncate mt-0.5 text-xs text-muted-foreground">
        <span class="flex items-center gap-1.5 truncate">{{ logName(rule.log) }}</span>
        <span class="tabular-nums">{{ hit.matches }}{{ hit.matches === 1 ? " event" : " events" }}</span>
        <span>{{ rule.source === "labs" ? "Labs" : "SigmaHQ" }}</span>
        <span v-if="elsewhere" class="flex items-center gap-1"><SystemIcon :platform="elsewhere" class="size-3.5!" />{{ platformName(elsewhere) }}</span>
      </span>
      <MatchTimeline v-if="span && offsets?.length" class="mx-1 col-start-4 row-start-1" :offsets="offsets" :span="span" />
    </button>
    <div v-if="open" class="mx-4 mt-1 mb-3 rounded-md bg-(--code-tab) text-xs">
      <p v-if="hit.shared?.length" class="border-b px-3.5 py-2 text-muted-foreground">
        Ran alongside {{ hit.shared.slice(0, 4).join(", ") }}{{ hit.shared.length > 4 ? ` and ${hit.shared.length - 4} more` : "" }}
      </p>
      <p v-else-if="hit.own" class="border-b px-3.5 py-2 text-muted-foreground">Ran alongside another test</p>
      <dl class="py-2.5">
        <div v-for="f in shown" :key="f.name" class="grid grid-cols-[minmax(0,8.5rem)_minmax(0,1fr)] gap-3 px-3.5 py-1">
          <dt class="truncate text-muted-foreground" :title="f.name">{{ f.name }}</dt>
          <dd class="max-h-40 overflow-y-auto font-mono whitespace-pre-wrap [overflow-wrap:anywhere]">
            {{ f.value }}<span v-if="hit.cut?.includes(f.name)" class="font-sans text-muted-foreground"> … (truncated)</span>
          </dd>
        </div>
      </dl>
      <pre v-if="showRule && rule.yaml" class="max-h-96 overflow-auto border-t px-3 py-2">{{ rule.yaml }}</pre>
      <div class="flex flex-wrap items-center gap-2 px-3 pt-1 pb-3">
        <Button size="sm" :disabled="opening" @click="openInStudio"><LoaderCircle v-if="opening" class="animate-spin" />Open in Studio</Button>
        <Button v-if="url" as-child size="sm" variant="ghost"
          ><a :href="url" target="_blank" rel="noopener">Rule on GitHub<ArrowUpRight /></a
        ></Button>
        <Button v-else size="sm" variant="ghost" @click="showRule = !showRule">{{ showRule ? "Hide rule" : "Show rule" }}</Button>
        <Button size="sm" variant="ghost" @click="copyEvent">{{ copied ? "Copied" : "Copy event" }}</Button>
        <Button v-if="fields.length > shown.length || all" size="sm" variant="ghost" @click="all = !all">
          {{ all ? "Fewer fields" : `All ${fields.length} fields` }}
        </Button>
      </div>
    </div>
  </li>
</template>
