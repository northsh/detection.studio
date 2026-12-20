<script lang="ts" setup>
/** The selected test: its steps with each one's outcome, its Sigma rules, and its definition as YAML. */
import { computed, ref, watch } from "vue";
import { Check, CircleAlert, Copy, LoaderCircle, Play, Trash2, X } from "lucide-vue-next";
import PrismEditor from "@/components/PrismEditor.vue";
import { Button } from "@/components/ui/button";
import { PACK_ID, definitionYaml, useLab, verdict } from "@/composables/useLab";
import { parseRules } from "@/lib/lab/rules";

const lab = useLab();
const test = lab.selected;
const result = lab.selectedResult;

type Tab = "steps" | "rules" | "definition";
const tab = ref<Tab>("steps");

const ruleCount = computed(() => {
  try {
    return parseRules(test.value?.rule ?? "").length;
  } catch {
    return 0;
  }
});
const ruleProblem = computed(() => {
  try {
    parseRules(test.value?.rule ?? "");
    return "";
  } catch (e) {
    return e instanceof Error ? e.message.split("\n")[0] : String(e);
  }
});

// The definition editor keeps its own text, so a half-typed edit that does not parse is not thrown away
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
watch(tab, (now) => {
  if (now === "definition" && !definitionProblem.value && test.value) definition.value = definitionYaml(test.value);
});
function editDefinition(text: string) {
  definition.value = text;
  definitionProblem.value = lab.applyDefinition(text);
}

const usesPack = computed(() => test.value?.pack === PACK_ID);
function togglePack(on: boolean) {
  lab.update({ pack: on ? PACK_ID : undefined });
  if (on) void lab.loadPack();
}

const runningStep = computed(() => (lab.running.value?.id === test.value?.id ? lab.running.value!.step : -2));
const busy = computed(() => lab.running.value?.id === test.value?.id || lab.queue.value.includes(test.value?.id ?? ""));

const firstLine = (text: string) => text.split("\n")[0];
const lineCount = (text: string) => text.split("\n").length;

function showStep(index: number) {
  lab.ruleFilter.value = null;
  lab.scope.value = lab.scope.value === index ? "test" : index;
}
</script>

<template>
  <div v-if="test" class="flex h-full min-h-0 flex-col">
    <!-- Title row -->
    <div class="flex shrink-0 items-start gap-3 px-3 pt-2.5 pb-2">
      <div class="min-w-0 flex-1">
        <h1 class="truncate text-[15px] leading-5 font-semibold">{{ test.title }}</h1>
        <p class="mt-0.5 flex flex-wrap gap-x-2 text-xs text-muted-foreground">
          <a
            v-if="test.attack"
            :href="`https://attack.mitre.org/techniques/${test.attack.replace('.', '/')}/`"
            target="_blank"
            rel="noopener"
            class="hover:text-foreground hover:underline"
          >
            ATT&amp;CK {{ test.attack }}
          </a>
          <span v-if="result" :class="verdict(result).tone === 'wrong' ? 'font-medium text-destructive' : ''">{{ verdict(result).text }}</span>
          <span v-else>Not run yet</span>
        </p>
      </div>
      <div class="flex shrink-0 items-center gap-1">
        <Button size="sm" variant="ghost" class="size-7 p-0" title="Duplicate this test" @click="lab.duplicate(test.id)"
          ><Copy class="size-3.5" /><span class="sr-only">Duplicate</span></Button
        >
        <Button v-if="test.origin !== 'builtin'" size="sm" variant="ghost" class="size-7 p-0" title="Delete this test" @click="lab.remove(test.id)">
          <Trash2 class="size-3.5" /><span class="sr-only">Delete</span>
        </Button>
        <Button size="sm" class="h-7" :disabled="lab.status.value !== 'ready' || busy" data-test-id="lab-run" @click="lab.run([test.id])">
          <LoaderCircle v-if="busy" class="size-3.5 animate-spin" /><Play v-else class="size-3.5" /> Run
        </Button>
      </div>
    </div>

    <!-- Tabs -->
    <div class="flex h-8 shrink-0 items-end gap-4 border-b px-3 text-sm">
      <button
        v-for="t in [
          { id: 'steps', label: `Steps (${test.steps.length})` },
          { id: 'rules', label: usesPack ? `Rules (${ruleCount} + SigmaHQ)` : `Rules (${ruleCount})` },
          { id: 'definition', label: 'Definition' },
        ] as { id: Tab; label: string }[]"
        :key="t.id"
        class="-mb-px border-b-2 pb-1.5"
        :class="tab === t.id ? 'border-primary font-medium' : 'border-transparent text-muted-foreground hover:text-foreground'"
        :data-test-id="`lab-tab-${t.id}`"
        @click="tab = t.id"
      >
        {{ t.label }}
      </button>
    </div>

    <!-- Steps -->
    <div v-show="tab === 'steps'" class="min-h-0 flex-1 overflow-y-auto">
      <p v-if="test.summary" class="px-3 pt-2 text-sm text-muted-foreground">{{ test.summary }}</p>

      <p v-if="result?.error" class="mx-3 mt-2 flex items-start gap-2 text-sm text-destructive">
        <CircleAlert class="mt-0.5 size-4 shrink-0" /> {{ result.error }}
      </p>
      <p v-else-if="test.gap && result && !result.pass" class="mx-3 mt-2 flex items-start gap-2 text-sm">
        <CircleAlert class="mt-0.5 size-4 shrink-0 text-destructive" />
        <span>{{ test.gap }}. Before reading on, try to fix the rule on the Rules tab and run the test again.</span>
      </p>
      <p v-for="e in result?.ruleErrors.slice(0, 3)" :key="e" class="mx-3 mt-2 text-xs text-destructive">Rule not evaluated: {{ e }}</p>

      <ol class="mt-2 border-t">
        <li
          v-for="(step, i) in test.steps"
          :key="i"
          class="cursor-pointer border-b border-l-2 px-3 py-2 hover:bg-muted/40"
          :class="lab.scope.value === i ? 'border-l-primary bg-muted/50' : 'border-l-transparent'"
          @click="showStep(i)"
        >
          <div class="flex items-start gap-2">
            <span class="mt-0.5 w-4 shrink-0 text-xs text-muted-foreground tabular-nums">{{ i + 1 }}</span>
            <div class="min-w-0 flex-1">
              <p v-if="step.name" class="text-sm leading-5">{{ step.name }}</p>
              <details v-if="lineCount(step.run) > 1" class="group" @click.stop>
                <summary class="cursor-pointer list-none font-mono text-xs leading-5 text-muted-foreground">
                  <span class="truncate">$ {{ firstLine(step.run) }}</span>
                  <span class="ml-2 font-sans underline-offset-2 group-open:hidden hover:underline">{{ lineCount(step.run) - 1 }} more lines</span>
                </summary>
                <pre class="mt-1 overflow-x-auto rounded bg-muted/60 p-2 font-mono text-xs leading-relaxed">{{ step.run }}</pre>
              </details>
              <code v-else class="block font-mono text-xs leading-5 break-all" :class="step.name ? 'text-muted-foreground' : ''">$ {{ step.run }}</code>
              <p v-if="step.note" class="text-xs leading-5 text-muted-foreground">{{ step.note }}</p>

              <!-- Rules that matched this step -->
              <ul v-if="result?.steps[i]?.detections.length" class="mt-1 space-y-0.5">
                <li v-for="d in result.steps[i].detections" :key="d.rule.title" class="flex items-baseline gap-2 text-xs">
                  <span class="w-12 shrink-0 text-muted-foreground">{{ d.rule.level ?? "" }}</span>
                  <button class="truncate text-left font-medium hover:underline" @click.stop="((lab.scope.value = i), (lab.ruleFilter.value = d.rule.title))">
                    {{ d.rule.title }}
                  </button>
                  <span class="shrink-0 text-muted-foreground tabular-nums">{{ d.events.length }} {{ d.events.length === 1 ? "event" : "events" }}</span>
                </li>
              </ul>
            </div>

            <!-- Expected and actual -->
            <div class="w-36 shrink-0 text-right text-xs leading-5">
              <template v-if="result?.steps[i]">
                <p class="flex items-center justify-end gap-1" :class="result.steps[i].pass === false ? 'font-medium text-destructive' : ''">
                  <X v-if="result.steps[i].pass === false" class="size-3.5" />
                  <Check v-else-if="result.steps[i].pass" class="size-3.5 text-muted-foreground" />
                  {{ result.steps[i].fired ? "Fired" : "Silent" }}
                </p>
                <p class="text-muted-foreground tabular-nums">{{ result.steps[i].window.length }} events logged</p>
              </template>
              <p v-else-if="runningStep === i" class="flex items-center justify-end gap-1 text-muted-foreground">
                <LoaderCircle class="size-3.5 animate-spin" /> Running
              </p>
              <p v-if="step.expect" class="text-muted-foreground">Should {{ step.expect === "fire" ? "fire" : "stay silent" }}</p>
            </div>
          </div>
        </li>
      </ol>
      <p class="px-3 py-2 text-xs text-muted-foreground">Select a step to show only its events. Edit the steps on the Definition tab.</p>
    </div>

    <!-- Rules -->
    <div v-show="tab === 'rules'" class="flex min-h-0 flex-1 flex-col">
      <label class="flex shrink-0 items-center gap-2 border-b px-3 py-1.5 text-xs">
        <input type="checkbox" :checked="usesPack" class="accent-primary" @change="togglePack(($event.target as HTMLInputElement).checked)" />
        <span
          >Also evaluate the SigmaHQ Linux rules<template v-if="lab.pack.value?.length"> ({{ lab.pack.value.length }})</template></span
        >
        <span v-if="lab.packError.value" class="text-destructive">{{ lab.packError.value }}</span>
        <span v-if="ruleProblem" class="ml-auto truncate text-destructive">{{ ruleProblem }}</span>
        <span v-else class="ml-auto text-muted-foreground">Separate rules with a line of ---</span>
      </label>
      <PrismEditor
        :key="test.id"
        :model-value="test.rule"
        language="yaml"
        tab-size="4"
        insert-spaces
        line-numbers
        :enable-autocompletion="false"
        class="min-h-0 flex-1 text-xs"
        @update:model-value="lab.update({ rule: $event })"
      />
    </div>

    <!-- Definition -->
    <div v-show="tab === 'definition'" class="flex min-h-0 flex-1 flex-col">
      <p class="shrink-0 border-b px-3 py-1.5 text-xs" :class="definitionProblem ? 'text-destructive' : 'text-muted-foreground'">
        {{ definitionProblem ?? "Each step has run (one command, or a script of several lines) and an optional expect: fire or silent." }}
      </p>
      <PrismEditor
        :key="test.id"
        :model-value="definition"
        language="yaml"
        tab-size="2"
        insert-spaces
        line-numbers
        :enable-autocompletion="false"
        class="min-h-0 flex-1 text-xs"
        @update:model-value="editDefinition"
      />
    </div>
  </div>
  <p v-else class="p-4 text-sm text-muted-foreground">Select a test, or create one.</p>
</template>
