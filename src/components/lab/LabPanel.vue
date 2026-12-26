<script lang="ts" setup>
/**
 * The lab inside the Studio: the open test file's steps with each one's
 * verdict, and the guest's terminal. The workspace's rule files grade the
 * steps, and the events a run records become the workspace's sample data.
 */
import { PhFlask } from "@phosphor-icons/vue";
import { workbench } from "@/composables/useWorkbench";
import { computed, ref, watch } from "vue";
import { useMediaQuery } from "@vueuse/core";
import { Check, CircleAlert, LoaderCircle, Play, RotateCcw, X } from "lucide-vue-next";
import LabTerminal from "@/components/lab/LabTerminal.vue";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import { ResizableHandle, ResizablePanel, ResizablePanelGroup } from "@/components/ui/resizable";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useStudioLab, verdict } from "@/composables/useStudioLab";
import { testScenario } from "@/lib/lab/files";
import type { ScenarioStep } from "@/lib/lab/scenario";
import { useWorkspaceStore } from "@/stores/WorkspaceStore";

const lab = useStudioLab();
const workspace = useWorkspaceStore();
const fs = computed(() => workspace.currentWorkspace!.fileStore());
const data = computed(() => workspace.currentWorkspace?.dataStore());

const tests = computed(() => fs.value.files.filter((f) => f.type === "test"));
const vmFile = computed(() => fs.value.files.find((f) => f.type === "vm")?.content);
/** Every rule file of the workspace as one multi-document YAML: what a test is graded with. */
const rules = computed(() =>
  fs.value.files
    .filter((f) => (f.type === "sigma" || f.type === "correlation") && f.content.trim())
    .map((f) => f.content.trim())
    .join("\n---\n"),
);
const ruleCount = computed(() => fs.value.files.filter((f) => (f.type === "sigma" || f.type === "correlation") && f.content.trim()).length);

// The test in view: the open file when it is a test, otherwise the one shown last
const chosenId = ref("");
watch(
  () => fs.value.getActiveFile(),
  (file) => {
    if (file?.type === "test") chosenId.value = file.id;
  },
  { immediate: true },
);
const test = computed(() => tests.value.find((t) => t.id === chosenId.value) ?? tests.value[0]);

const parsed = computed<{ steps: ScenarioStep[]; gap?: string; problem: string }>(() => {
  if (!test.value) return { steps: [], problem: "" };
  try {
    const { steps, gap } = testScenario(test.value.name, test.value.content, "");
    return { steps, gap, problem: "" };
  } catch (e) {
    return { steps: [], problem: e instanceof Error ? e.message.split("\n")[0] : String(e) };
  }
});
const result = computed(() => (test.value ? lab.results[test.value.id] : undefined));
const problem = computed(() => parsed.value.problem || (test.value ? lab.problems[test.value.id] : "") || "");
const runningStep = computed(() => (test.value && lab.running.value?.fileId === test.value.id ? lab.running.value.step : -2));
const busy = computed(() => lab.busy.value);

async function run() {
  if (!test.value) return;
  const file = test.value;
  const done = await lab.run(file, rules.value, vmFile.value);
  // The recorded events become the sample data, so the editor and the data pane grade rule edits live
  if (done?.steps.length) data.value?.setCurrentDataFrame(lab.sampleData(done));
}

// A rule edit, a new rule file or the SigmaHQ switch: grade the recorded events again, without the guest
watch([rules, () => lab.usePack.value, () => tests.value.map((t) => t.content).join("\0")], () => lab.regradeSoon(tests.value, rules.value));

const guest = computed(() => {
  switch (lab.status.value) {
    case "idle":
      return "The VM starts with the first run";
    case "loading":
      return lab.progress.value;
    case "ready":
      return lab.stale(vmFile.value) ? "The VM file changed since the VM started" : "VM running";
    case "missing":
      return "This build has no guest image";
    default:
      return lab.failure.value;
  }
});
// Side by side needs width: on a phone the steps and the terminal take turns
const isPhone = useMediaQuery("(max-width: 639px)");
const phonePane = ref<"steps" | "terminal">("steps");
const firstLine = (text: string) => text.split("\n")[0];
const lineCount = (text: string) => text.trim().split("\n").length;
</script>

<template>
  <div
    class="pane [contain:inline-size]"
    data-pane="lab"
    :data-active="workbench.active === 'lab' ? '' : undefined"
    data-test-id="lab-panel"
    @pointerdown.capture="workbench.active = 'lab'"
  >
    <!-- One row: which test, how it went, the guest's state, and the two actions -->
    <div class="flex h-10 shrink-0 items-center gap-3 border-b px-3">
      <PhFlask weight="duotone" class="pane-icon" />
      <h2 class="shrink-0 text-xs font-semibold">Lab</h2>
      <Select v-if="tests.length > 1" :model-value="test?.id" @update:model-value="chosenId = String($event)">
        <SelectTrigger class="h-7 w-48 text-xs" size="sm"><SelectValue /></SelectTrigger>
        <SelectContent>
          <SelectItem v-for="t in tests" :key="t.id" :value="t.id" class="text-xs">{{ t.name }}</SelectItem>
        </SelectContent>
      </Select>
      <span v-else-if="test" class="min-w-0 truncate text-xs max-sm:hidden">{{ test.name }}</span>

      <p class="flex min-w-0 items-center gap-x-3 truncate text-xs text-muted-foreground" data-test-id="lab-status">
        <span v-if="result" class="font-medium" :class="verdict(result).wrong ? 'text-destructive' : 'text-foreground'" data-test-id="lab-verdict">
          {{ verdict(result).text }}
        </span>
        <span class="flex min-w-0 items-center gap-1.5" :class="lab.status.value === 'error' || lab.status.value === 'missing' ? 'text-destructive' : ''">
          <LoaderCircle v-if="lab.status.value === 'loading'" class="size-3 shrink-0 animate-spin" />
          <span class="truncate" data-test-id="lab-guest">{{ guest }}</span>
        </span>
      </p>

      <div class="ml-auto flex shrink-0 items-center gap-2">
        <div class="flex items-center gap-1.5 max-lg:hidden">
          <Checkbox id="lab-pack" :model-value="lab.usePack.value" @update:model-value="lab.setPack($event === true)" />
          <Label
            for="lab-pack"
            class="text-xs font-normal"
            :title="lab.packError.value || 'Grade each step with SigmaHQ\'s Linux rules as well as the workspace\'s'"
          >
            SigmaHQ Linux rules<template v-if="lab.usePack.value && lab.pack.value?.length"> ({{ lab.pack.value.length }})</template>
          </Label>
        </div>
        <Button
          v-if="lab.status.value !== 'idle'"
          size="sm"
          :variant="lab.stale(vmFile) ? 'outline' : 'ghost'"
          class="h-7 gap-1.5 px-2 text-xs"
          :disabled="busy"
          title="Restore the guest from its saved state and apply the VM file"
          @click="lab.restart(vmFile)"
        >
          <RotateCcw class="size-3.5" /><span class="max-sm:sr-only">Restart VM</span>
        </Button>
        <Button size="sm" class="h-7 gap-1.5 px-2.5 text-xs" :disabled="busy || !test || !!parsed.problem" data-test-id="lab-run" @click="run">
          <LoaderCircle v-if="runningStep > -2" class="size-3.5 animate-spin" /><Play v-else class="size-3.5" />Run test
        </Button>
      </div>
    </div>

    <div v-if="isPhone" class="flex shrink-0 border-b text-xs" role="tablist">
      <button
        v-for="pane in ['steps', 'terminal'] as const"
        :key="pane"
        role="tab"
        :aria-selected="phonePane === pane"
        class="h-8 flex-1 border-b-2"
        :class="phonePane === pane ? 'border-primary font-medium' : 'border-transparent text-muted-foreground'"
        @click="phonePane = pane"
      >
        {{ pane === "steps" ? "Steps" : "Terminal" }}
      </button>
    </div>
    <ResizablePanelGroup :key="isPhone ? 'phone' : 'wide'" :auto-save-id="isPhone ? undefined : 'studio-lab'" direction="horizontal" class="min-h-0 flex-1">
      <ResizablePanel
        v-show="!isPhone || phonePane === 'steps'"
        :default-size="55"
        :min-size="isPhone ? 0 : 25"
        class="min-w-0"
        :class="isPhone ? 'flex-none! basis-full!' : ''"
      >
        <div class="h-full overflow-auto [&>[data-slot=table-container]]:overflow-visible">
          <p v-if="!test" class="px-3 py-4 text-sm text-muted-foreground">
            The workspace has no test file. Add one from the + menu above the file list: a blank test, an example, or an Atomic Red Team technique.
          </p>
          <template v-else>
            <p v-if="problem" class="flex items-start gap-2 border-b px-3 py-1.5 text-xs text-destructive">
              <CircleAlert class="mt-px size-3.5 shrink-0" />{{ problem }}
            </p>
            <p v-if="!ruleCount && !lab.usePack.value" class="border-b px-3 py-1.5 text-xs text-muted-foreground">
              The workspace has no Sigma rule, so every step stays silent. Add a rule, or tick SigmaHQ Linux rules.
            </p>
            <p v-for="e in result?.ruleErrors.slice(0, 3)" :key="e" class="border-b px-3 py-1.5 text-xs text-destructive">Rule not evaluated: {{ e }}</p>
            <p v-if="parsed.gap && result && !result.pass" class="flex items-start gap-2 border-b px-3 py-1.5 text-xs">
              <CircleAlert class="mt-px size-3.5 shrink-0 text-destructive" />
              <span>{{ parsed.gap }}. Before reading on, try to fix the rule: the steps are graded again as you type.</span>
            </p>

            <Table class="text-xs">
              <TableHeader class="sticky top-0 z-10 bg-background shadow-[inset_0_-1px_0_var(--border)]">
                <TableRow class="border-0 hover:bg-transparent">
                  <TableHead class="h-7 w-px px-3 text-[11px] font-normal text-muted-foreground">#</TableHead>
                  <TableHead class="h-7 px-2 text-[11px] font-normal text-muted-foreground">Step</TableHead>
                  <TableHead class="h-7 px-2 text-[11px] font-normal text-muted-foreground max-sm:hidden">Expected</TableHead>
                  <TableHead class="h-7 px-2 text-[11px] font-normal text-muted-foreground">Result</TableHead>
                  <TableHead class="h-7 px-2 text-right text-[11px] font-normal text-muted-foreground max-sm:hidden">Events</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                <TableRow v-for="(step, i) in parsed.steps" :key="i" class="align-top hover:bg-transparent" :data-test-id="`lab-step-${i + 1}`">
                  <TableCell class="px-3 py-1.5 align-top text-muted-foreground tabular-nums">{{ i + 1 }}</TableCell>
                  <TableCell class="w-full px-2 py-1.5 whitespace-normal">
                    <p v-if="step.name" class="leading-5">{{ step.name }}</p>
                    <code class="block font-mono text-[11px] leading-5 break-all" :class="step.name ? 'text-muted-foreground' : ''">
                      $ {{ firstLine(step.run) }}
                      <span v-if="lineCount(step.run) > 1" class="font-sans text-muted-foreground">and {{ lineCount(step.run) - 1 }} more lines</span>
                    </code>
                    <p v-if="step.note" class="leading-5 text-muted-foreground">{{ step.note }}</p>
                    <ul v-if="result?.steps[i]?.detections.length" class="mt-0.5">
                      <li v-for="d in result.steps[i].detections" :key="d.rule.title" class="flex items-baseline gap-2 leading-5">
                        <span class="font-medium text-primary">{{ d.rule.title }}</span>
                        <span class="shrink-0 text-muted-foreground">
                          {{ d.rule.level }}{{ d.rule.level ? ", " : "" }}{{ d.events.length }} {{ d.events.length === 1 ? "event" : "events" }}
                        </span>
                      </li>
                    </ul>
                  </TableCell>
                  <TableCell class="px-2 py-1.5 align-top text-muted-foreground max-sm:hidden">{{
                    step.expect === "fire" ? "Fire" : step.expect === "silent" ? "Silent" : ""
                  }}</TableCell>
                  <TableCell class="px-2 py-1.5 align-top">
                    <span v-if="runningStep === i" class="flex items-center gap-1 text-muted-foreground"
                      ><LoaderCircle class="size-3.5 animate-spin" />Running</span
                    >
                    <span
                      v-else-if="result?.steps[i]"
                      class="flex items-center gap-1"
                      :class="result.steps[i].pass === false ? 'font-medium text-destructive' : ''"
                    >
                      <X v-if="result.steps[i].pass === false" class="size-3.5" />
                      <Check v-else-if="result.steps[i].pass" class="size-3.5 text-muted-foreground" />
                      {{ result.steps[i].fired ? "Fired" : result.steps[i].missing ? "Did not run" : "Silent" }}
                      <span v-if="result.steps[i].pass === false" class="font-normal sm:hidden">(expected {{ step.expect }})</span>
                    </span>
                    <span v-if="result?.steps[i]?.missing && runningStep !== i" class="block text-muted-foreground" data-test-id="lab-step-missing">
                      The guest has no <code class="font-mono">{{ result.steps[i].missing!.join(", ") }}</code>
                    </span>
                  </TableCell>
                  <TableCell class="px-2 py-1.5 text-right align-top text-muted-foreground tabular-nums max-sm:hidden">{{
                    result?.steps[i]?.window.length ?? ""
                  }}</TableCell>
                </TableRow>
              </TableBody>
            </Table>
            <p v-if="result?.steps.length" class="px-3 py-2 text-xs text-muted-foreground">
              The recorded events are the workspace's sample data, with the step in <code class="font-mono">lab_step</code>. Export the workspace for the rules,
              each step's events and a check.sh that replays them with sigma match.
            </p>
          </template>
        </div>
      </ResizablePanel>
      <ResizableHandle v-show="!isPhone" />
      <ResizablePanel
        v-show="!isPhone || phonePane === 'terminal'"
        :default-size="45"
        :min-size="isPhone ? 0 : 20"
        class="min-w-0"
        :class="isPhone ? 'flex-none! basis-full!' : ''"
      >
        <LabTerminal v-if="lab.status.value !== 'idle'" />
        <div v-else class="flex h-full flex-col items-start justify-center gap-2 bg-[#0b0d10] px-4 text-xs text-white/60">
          <p>A 32-bit Alpine Linux guest runs in this tab. It restores from a saved state in about a second after a 27 MB download.</p>
          <Button size="sm" variant="secondary" class="h-7 text-xs" data-test-id="lab-start" @click="lab.start(vmFile)">Start the VM</Button>
        </div>
      </ResizablePanel>
    </ResizablePanelGroup>
  </div>
</template>
