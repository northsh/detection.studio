<script lang="ts" setup>
/**
 * The lab: a Linux guest running in the browser (v86), its syslog and audit
 * records parsed into an SQLite store, and Sigma rules graded against the
 * events each test's commands produce. Three resizable panes, as in the
 * Studio: the test library, the selected test over the guest's terminal, and
 * the telemetry.
 */
import { computed, onBeforeUnmount, onMounted, ref } from "vue";
import { useHead } from "@unhead/vue";
import { useEventListener, useMediaQuery } from "@vueuse/core";
import { BookOpen, CircleAlert, Download, LoaderCircle, MoreVertical, Play, Plus, RotateCcw } from "lucide-vue-next";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuCheckboxItem,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { ResizableHandle, ResizablePanel, ResizablePanelGroup } from "@/components/ui/resizable";
import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import LabAtomicDialog from "@/components/lab/LabAtomicDialog.vue";
import LabTelemetry from "@/components/lab/LabTelemetry.vue";
import LabTerminal from "@/components/lab/LabTerminal.vue";
import LabTestDetail from "@/components/lab/LabTestDetail.vue";
import LabTestList from "@/components/lab/LabTestList.vue";
import { provideLab } from "@/composables/useLab";

useHead({
  title: "Lab | detection.studio",
  meta: [{ name: "description", content: "Run attack commands in a Linux guest in the browser and grade Sigma rules against its syslog and audit records." }],
});

const lab = provideLab();
const importOpen = ref(false);

// Below lg the three panes become three tabs
const wide = useMediaQuery("(min-width: 1024px)");
type Pane = "tests" | "guest" | "telemetry";
const pane = ref<Pane>("tests");
const PANES: { id: Pane; label: string }[] = [
  { id: "tests", label: "Tests" },
  { id: "guest", label: "Guest" },
  { id: "telemetry", label: "Telemetry" },
];

const ready = computed(() => lab.status.value === "ready");
const busy = computed(() => lab.running.value !== null || lab.queue.value.length > 0);
const tally = computed(() => {
  const all = Object.values(lab.results);
  return { run: all.length, wrong: all.filter((r) => !r.pass).length };
});

function runAll() {
  void lab.run(lab.tests.value.map((t) => t.id));
}

// Ctrl or Cmd with Enter runs the selected test from anywhere but the SQL box, which runs its query
useEventListener("keydown", (e: KeyboardEvent) => {
  if (e.key !== "Enter" || !(e.ctrlKey || e.metaKey) || (e.target as HTMLElement | null)?.getAttribute?.("aria-label") === "SQL query") return;
  e.preventDefault();
  void lab.run([lab.selectedId.value]);
});

onMounted(() => void lab.start());
onBeforeUnmount(() => lab.dispose());
</script>

<template>
  <div class="flex h-screen w-full max-w-full flex-col overflow-clip" data-test-id="lab">
    <header class="flex h-12 shrink-0 items-center gap-2 px-3">
      <SidebarTrigger class="shrink-0" />
      <Separator class="h-4! shrink-0" orientation="vertical" />
      <span class="text-sm font-semibold">Lab</span>

      <!-- Guest status: plain text while it works, colour only when it does not -->
      <span class="flex min-w-0 items-center gap-1.5 text-xs text-muted-foreground" data-test-id="lab-status">
        <template v-if="lab.status.value === 'loading'"
          ><LoaderCircle class="size-3.5 shrink-0 animate-spin" /><span class="truncate">{{ lab.progress.value }}</span></template
        >
        <template v-else-if="lab.status.value === 'ready'">
          <span class="truncate"
            >{{ lab.running.value ? "Running a test" : "Guest ready" }}<span class="hidden md:inline">, {{ lab.telemetryCount.value }} events</span></span
          >
        </template>
        <template v-else-if="lab.status.value === 'error'"
          ><CircleAlert class="size-3.5 shrink-0 text-destructive" /><span class="truncate text-destructive">{{ lab.failure.value }}</span></template
        >
      </span>

      <div class="ml-auto flex shrink-0 items-center gap-1.5">
        <span v-if="tally.run" class="mr-1 hidden text-xs tabular-nums sm:inline" data-test-id="lab-tally">
          <span v-if="tally.wrong" class="font-medium text-destructive">{{ tally.wrong }} wrong</span>
          <span class="text-muted-foreground">{{ tally.wrong ? ", " : "" }}{{ tally.run - tally.wrong }} of {{ tally.run }} as expected</span>
        </span>
        <Button size="sm" variant="outline" class="h-8" :disabled="!ready || busy" title="Restore the guest and clear events and results" @click="lab.reset()">
          <RotateCcw class="size-3.5" /><span class="hidden sm:inline">Reset</span>
        </Button>
        <Button size="sm" class="h-8" :disabled="!ready || busy" data-test-id="lab-run-all" @click="runAll">
          <LoaderCircle v-if="busy" class="size-3.5 animate-spin" /><Play v-else class="size-3.5" /> Run all
        </Button>
        <DropdownMenu>
          <DropdownMenuTrigger as-child>
            <Button size="sm" variant="ghost" class="size-8 p-0"><MoreVertical class="size-4" /><span class="sr-only">More options</span></Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" class="min-w-64">
            <DropdownMenuItem class="gap-2" @click="importOpen = true"><Download class="size-4" /> Import an Atomic Red Team technique</DropdownMenuItem>
            <DropdownMenuItem class="gap-2" @click="lab.create()"><Plus class="size-4" /> New test</DropdownMenuItem>
            <DropdownMenuSeparator />
            <DropdownMenuCheckboxItem v-model="lab.freshGuest.value">Restore the guest before each test</DropdownMenuCheckboxItem>
            <DropdownMenuSeparator />
            <DropdownMenuItem as-child>
              <router-link to="/docs" class="flex cursor-pointer items-center gap-2"><BookOpen class="size-4" /> Docs</router-link>
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </div>
    </header>

    <!-- A build without the guest image has nothing to run -->
    <div v-if="lab.status.value === 'missing'" class="flex-1 px-4 py-10">
      <p class="mx-auto flex max-w-xl items-start gap-2 text-sm">
        <CircleAlert class="mt-0.5 size-4 shrink-0 text-destructive" />
        <span
          >This build has no guest image. Run <code>lab/vm/build.sh</code> (Docker, Python 3 and Bun) to create <code>public/lab/vm</code>, then reload.</span
        >
      </p>
    </div>

    <!-- Three panes, side by side -->
    <div v-else-if="wide" class="min-h-0 flex-1 px-1 pb-1">
      <ResizablePanelGroup auto-save-id="lab-columns" direction="horizontal" class="size-full min-h-0">
        <ResizablePanel :default-size="19" :min-size="12" class="min-w-0">
          <div class="size-full overflow-hidden rounded-md border bg-background"><LabTestList @import="importOpen = true" /></div>
        </ResizablePanel>
        <ResizableHandle class="mx-0.5 bg-transparent" />
        <ResizablePanel :default-size="43" :min-size="25" class="min-w-0">
          <ResizablePanelGroup auto-save-id="lab-centre" direction="vertical" class="size-full min-h-0">
            <ResizablePanel :default-size="56" :min-size="20" class="min-h-0">
              <div class="size-full overflow-hidden rounded-md border bg-background"><LabTestDetail /></div>
            </ResizablePanel>
            <ResizableHandle class="my-0.5 bg-transparent" />
            <ResizablePanel :default-size="44" :min-size="12" class="min-h-0">
              <div class="size-full overflow-hidden rounded-md border"><LabTerminal /></div>
            </ResizablePanel>
          </ResizablePanelGroup>
        </ResizablePanel>
        <ResizableHandle class="mx-0.5 bg-transparent" />
        <ResizablePanel :default-size="38" :min-size="20" class="min-w-0">
          <div class="size-full overflow-hidden rounded-md border bg-background"><LabTelemetry /></div>
        </ResizablePanel>
      </ResizablePanelGroup>
    </div>

    <!-- One pane at a time on a phone or a narrow window -->
    <div v-else class="flex min-h-0 flex-1 flex-col">
      <div class="flex h-9 shrink-0 border-y text-sm">
        <button
          v-for="p in PANES"
          :key="p.id"
          class="flex-1 border-b-2"
          :class="pane === p.id ? 'border-primary font-medium' : 'border-transparent text-muted-foreground'"
          @click="pane = p.id"
        >
          {{ p.label }}
        </button>
      </div>
      <div v-show="pane === 'tests'" class="flex min-h-0 flex-1 flex-col">
        <div class="h-2/5 min-h-0 shrink-0 border-b"><LabTestList @import="importOpen = true" /></div>
        <div class="min-h-0 flex-1"><LabTestDetail /></div>
      </div>
      <div v-show="pane === 'guest'" class="min-h-0 flex-1"><LabTerminal /></div>
      <div v-show="pane === 'telemetry'" class="min-h-0 flex-1"><LabTelemetry /></div>
    </div>

    <LabAtomicDialog v-model:open="importOpen" />
  </div>
</template>
