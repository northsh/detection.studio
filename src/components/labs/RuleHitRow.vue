<script setup lang="ts">
/** One rule that matched: opens to the event it matched, with a button that takes both to the Studio. */
import { computed, ref } from "vue";
import { useRouter } from "vue-router";
import { ArrowUpRight, ChevronRight, LoaderCircle } from "lucide-vue-next";
import { toast } from "vue-sonner";
import { Button } from "@/components/ui/button";
import LevelMark from "@/components/workbench/LevelMark.vue";
import RuleGroupIcon from "@/components/sigma/RuleGroupIcon.vue";
import LevelText from "./LevelText.vue";
import { eventFields, labsSeed, logName, rawUrl, ruleUrl, type LabsEvent, type LabsRule, type RuleHit } from "@/lib/labs";
import { fetchRule } from "@/lib/githubRule";
import { useWorkspaceStore } from "@/stores/WorkspaceStore";
import { useSettingsStore } from "@/stores/SettingsStore";

const props = defineProps<{ test: string; hit: RuleHit; rule: LabsRule; event: LabsEvent; sigma: string }>();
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

async function openInStudio() {
  opening.value = true;
  try {
    const yaml = props.rule.yaml ?? (await fetchRule(rawUrl(props.rule, props.sigma)));
    workspaces.workspaceFromExample(labsSeed(props.test, props.rule, yaml, props.event, settings.defaultSIEM));
    await router.push("/");
  } catch (e) {
    toast.error(e instanceof Error ? e.message : "The rule did not load.");
  } finally {
    opening.value = false;
  }
}
</script>

<template>
  <li class="border-b last:border-b-0" :data-rule="hit.id">
    <button type="button" class="flex w-full items-start gap-2 px-4 py-2.5 text-left hover:bg-accent/50" :aria-expanded="open" @click="open = !open">
      <ChevronRight class="mt-0.5 size-4 shrink-0 text-muted-foreground transition-transform" :class="open && 'rotate-90'" />
      <span class="min-w-0 flex-1">
        <span class="block text-sm leading-snug">{{ rule.title }}</span>
        <span class="mt-1 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-xs text-muted-foreground">
          <span class="flex items-center gap-1.5"><LevelMark :level="rule.level" aria-hidden="true" /><LevelText :level="rule.level" /></span>
          <span class="flex items-center gap-1"><RuleGroupIcon :icon="{ kind: 'log', name: rule.log }" />{{ logName(rule.log) }}</span>
          <span>{{ hit.matches === 1 ? "1 event" : `${hit.matches} events` }}</span>
          <span>{{ rule.source === "labs" ? "Labs" : "SigmaHQ" }}</span>
        </span>
      </span>
    </button>
    <div v-if="open" class="space-y-3 pb-4 pl-10 pr-4">
      <p v-if="hit.shared?.length" class="text-xs text-muted-foreground">
        Running at the same time: {{ hit.shared.slice(0, 4).join(", ") }}{{ hit.shared.length > 4 ? ` and ${hit.shared.length - 4} more` : "" }}
      </p>
      <p v-else-if="hit.own" class="text-xs text-muted-foreground">Another test was running at the same time</p>
      <dl class="overflow-hidden rounded-md border text-xs">
        <div v-for="f in shown" :key="f.name" class="grid grid-cols-[minmax(0,8.5rem)_minmax(0,1fr)] gap-3 border-b px-2.5 py-1.5 last:border-b-0">
          <dt class="truncate text-muted-foreground" :title="f.name">{{ f.name }}</dt>
          <dd class="max-h-40 overflow-y-auto whitespace-pre-wrap break-all font-mono">
            {{ f.value }}<span v-if="hit.cut?.includes(f.name)" class="font-sans text-muted-foreground"> … (cut here)</span>
          </dd>
        </div>
      </dl>
      <pre v-if="showRule && rule.yaml" class="max-h-96 overflow-auto rounded-md border p-3 text-xs">{{ rule.yaml }}</pre>
      <div class="flex flex-wrap items-center gap-2">
        <Button size="sm" :disabled="opening" @click="openInStudio"><LoaderCircle v-if="opening" class="animate-spin" />Open in Studio</Button>
        <Button v-if="url" as-child size="sm" variant="outline"
          ><a :href="url" target="_blank" rel="noopener">Rule on GitHub<ArrowUpRight /></a
        ></Button>
        <Button v-else size="sm" variant="outline" @click="showRule = !showRule">{{ showRule ? "Hide rule" : "Show rule" }}</Button>
        <Button v-if="fields.length > shown.length || all" size="sm" variant="ghost" @click="all = !all">{{
          all ? "Main fields" : `All ${fields.length} fields`
        }}</Button>
      </div>
    </div>
  </li>
</template>
