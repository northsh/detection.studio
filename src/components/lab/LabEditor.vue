<script lang="ts" setup>
/** The selected test's Sigma rules and its steps as YAML, in the Studio's editor. */
import { computed, ref, watch } from "vue";
import PrismEditor from "@/components/PrismEditor.vue";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { PACK_ID, definitionYaml, useLab } from "@/composables/useLab";
import { parseRules } from "@/lib/lab/rules";

const lab = useLab();
const test = lab.selected;
const tab = ref("rule");

const ruleProblem = computed(() => {
  try {
    return parseRules(test.value?.rule ?? "").length ? "" : "The editor holds no rule with a detection.";
  } catch (e) {
    return e instanceof Error ? e.message.split("\n")[0] : String(e);
  }
});

// The steps editor keeps its own text, so a half-typed edit that does not parse is not thrown away
const definition = ref("");
const definitionProblem = ref<string | null>(null);
watch(
  () => lab.selectedId.value,
  () => {
    definition.value = test.value ? definitionYaml(test.value) : "";
    definitionProblem.value = null;
  },
  { immediate: true },
);
function editDefinition(text: string) {
  definition.value = text;
  definitionProblem.value = lab.applyDefinition(text);
}

const usesPack = computed(() => test.value?.pack === PACK_ID);
function togglePack(on: boolean) {
  lab.update({ pack: on ? PACK_ID : undefined });
  if (on) void lab.loadPack();
}
</script>

<template>
  <Tabs v-if="test" v-model="tab" class="flex h-full min-h-0 flex-col gap-0">
    <div class="flex h-10 shrink-0 items-center gap-3 border-b px-2">
      <TabsList class="h-7">
        <TabsTrigger value="rule" class="px-2.5 text-xs" data-test-id="lab-tab-rule">Rule</TabsTrigger>
        <TabsTrigger value="steps" class="px-2.5 text-xs" data-test-id="lab-tab-definition">Test steps</TabsTrigger>
      </TabsList>
      <p v-if="tab === 'rule' && ruleProblem" class="min-w-0 truncate text-xs text-destructive">{{ ruleProblem }}</p>
      <p v-else-if="tab === 'steps' && definitionProblem" class="min-w-0 truncate text-xs text-destructive">{{ definitionProblem }}</p>
      <div v-if="tab === 'rule'" class="ml-auto flex shrink-0 items-center gap-2">
        <Checkbox id="lab-pack" :model-value="usesPack" @update:model-value="togglePack($event === true)" />
        <Label for="lab-pack" class="text-xs font-normal">
          SigmaHQ Linux rules<template v-if="usesPack && lab.pack.value?.length"> ({{ lab.pack.value.length }})</template>
        </Label>
      </div>
      <p v-else class="ml-auto hidden shrink-0 text-xs text-muted-foreground xl:block">run: a command or a script. expect: fire or silent.</p>
    </div>
    <p v-if="lab.packError.value && usesPack" class="shrink-0 border-b px-3 py-1.5 text-xs text-destructive">{{ lab.packError.value }}</p>

    <TabsContent value="rule" class="mt-0 min-h-0 flex-1">
      <PrismEditor
        :key="test.id"
        :model-value="test.rule"
        language="yaml"
        tab-size="4"
        insert-spaces
        line-numbers
        :enable-autocompletion="false"
        class="h-full text-xs"
        @update:model-value="lab.update({ rule: $event })"
      />
    </TabsContent>
    <TabsContent value="steps" class="mt-0 min-h-0 flex-1">
      <PrismEditor
        :key="test.id"
        :model-value="definition"
        language="yaml"
        tab-size="2"
        insert-spaces
        line-numbers
        :enable-autocompletion="false"
        class="h-full text-xs"
        @update:model-value="editDefinition"
      />
    </TabsContent>
  </Tabs>
</template>
