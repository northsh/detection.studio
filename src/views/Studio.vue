<script lang="ts" setup>
import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { Button } from "@/components/ui/button";
import Editor from "@/components/Editor.vue";
import { BookOpen, MoreVertical, Share, Download, PanelRight, ListChecks } from "lucide-vue-next";
import { useWorkspaceStore } from "@/stores/WorkspaceStore.ts";
import { computed, nextTick, onMounted } from "vue";
import ShareButton from "@/components/ShareWorkspaceButton.vue";
import DataView from "@/components/DataView.vue";
import SIEMSelector from "@/components/SIEMSelector.vue";
import PipelineSelector from "@/components/PipelineSelector.vue";
import { useEventListener, useMediaQuery } from "@vueuse/core";
import { usePhone, type PhonePane } from "@/composables/usePhone";
import PhoneTabs from "@/components/workbench/PhoneTabs.vue";
import { revealRequest } from "@/lib/reveal";
import { useDataUpload } from "@/composables/useDataUpload";
import { useOverflowItems } from "@/composables/useOverflowItems";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";

import { ResizableHandle, ResizablePanel, ResizablePanelGroup } from "@/components/ui/resizable";
import { useHead } from "@unhead/vue";
import ExportButton from "@/components/ExportButton.vue";
import BulkConvertDialog from "@/components/BulkConvertDialog.vue";
import { exportWorkspace } from "@/lib/exportWorkspace";
import SiemOutputQuery from "@/components/SiemOutputQuery.vue";
import { defineAsyncComponent } from "vue";
import { LAB_EXAMPLES, labFiles } from "@/composables/useStudioLab";
import { scenarioFiles } from "@/lib/lab/files";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { useWorkspaceSharingStore } from "@/stores/ShareStore";
import { useClipboard } from "@vueuse/core";
import { ref } from "vue";
import { useRoute, useRouter } from "vue-router";
import { watch } from "vue";
import { toast } from "vue-sonner";
import { openExampleLink } from "@/lib/openDocsExample";
import FolderDialogs from "@/components/FolderDialogs.vue";
import ProblemsPanel from "@/components/ProblemsPanel.vue";
import Pane from "@/components/workbench/Pane.vue";
import MenuBar from "@/components/workbench/MenuBar.vue";
import StatusBar from "@/components/workbench/StatusBar.vue";
import { Sheet, SheetContent, SheetDescription, SheetTitle } from "@/components/ui/sheet";
import { PhMagnifyingGlassPlus, PhMonitorPlay, PhUploadSimple } from "@phosphor-icons/vue";
import { provideProblems } from "@/composables/useProblems";
import { useFileHistory } from "@/composables/useFileHistory";
import DeletedFilesDialog from "@/components/DeletedFilesDialog.vue";
import { layoutVersion, moveLayout, restoreWorkbench, setPane, togglePane, workbench, type PaneId } from "@/composables/useWorkbench";
import { useStudioCommands } from "@/composables/useStudioCommands";
import { converterReady, getConverter } from "@/lib/sigmaEngine";
import { syncOffline } from "@/lib/offline";
import { connectFolder, followFiles, refreshOnReturn } from "@/lib/folder/session";
import { fetchRule, rawRuleUrl, ruleSeed } from "@/lib/githubRule";
import { PLACEHOLDERS_FILE } from "@/lib/placeholders";
import { placeholderToast } from "@/composables/usePlaceholders";

/**
 * Head
 */
useHead({
  title: "Detection Studio | detection.studio",
  meta: [
    {
      name: "description",
      content: "Design, build and share detection rules for your security tools.",
    },
  ],
});

const workspaceStore = useWorkspaceStore();
const shareStore = useWorkspaceSharingStore();

// Links into the Studio from the docs or a README: /?example=deeper/dcsync
// opens that page's first example in a new workspace, &section=<heading id>
// the first example under that heading. The query is dropped once it is
// opened, so a reload does not open it twice.
const route = useRoute();
const router = useRouter();
watch(
  () => route.query.example,
  async (example) => {
    if (typeof example !== "string" || !example) return;
    const section = typeof route.query.section === "string" ? route.query.section : null;
    const { example: _e, section: _s, ...rest } = route.query;
    router.replace({ query: rest, hash: route.hash });
    try {
      const workspace = await openExampleLink(example, section);
      if (!workspace) toast.error(`The docs page "${example}" has no example to open.`);
    } catch (e) {
      console.error(e);
      toast.error("The docs examples did not load. Reload the page and try again.");
    }
  },
  { immediate: true },
);

// /?lab=<test id> opens one of the lab's shipped tests with its rules in a new
// workspace, from the "run it in the lab" links on technique pages. A
// workspace an earlier visit opened for the same test is reused.
watch(
  () => route.query.lab,
  (lab) => {
    if (typeof lab !== "string" || !lab) return;
    const { lab: _l, ...rest } = route.query;
    router.replace({ query: rest, hash: route.hash });
    const example = LAB_EXAMPLES.find((e) => e.id === lab);
    if (!example) {
      toast.error(`The lab has no test named "${lab}".`);
      return;
    }
    const origin = `lab/${example.id}`;
    const opened = workspaceStore.availableWorkspaces.find((w) => w.origin === origin);
    if (opened) {
      workspaceStore.setCurrentWorkspace(opened);
      return;
    }
    const workspace = workspaceStore.newWorkspace(`Lab: ${example.title}`, "free");
    const { test, rules } = scenarioFiles(example.scenario);
    const files = [...rules, { ...test, type: "test" as const }].map((f) => ({ ...f, id: crypto.randomUUID(), active: false }));
    const testId = files[files.length - 1].id;
    workspace.fileStore().$patch((state) => {
      // The test is the open file, so the lab panel shows; the first rule is the one the query follows
      state.files = files.map((f) => ({ ...f, active: f.id === testId }));
      state.openFiles = [testId];
      state.currentlyOpenFileId = testId;
    });
    workspace.sigmaStore().active_sigma_rule_file_id = files[0].id;
    workspace.origin = origin;
  },
  { immediate: true },
);

// /?rule=<raw.githubusercontent.com URL> opens a Sigma rule from GitHub in a new
// workspace, from the "Open in Studio" links beside rules the docs cite.
watch(
  () => route.query.rule,
  async (rule) => {
    if (typeof rule !== "string" || !rule) return;
    const { rule: _r, ...rest } = route.query;
    router.replace({ query: rest, hash: route.hash });
    const raw = rawRuleUrl(rule);
    if (!raw) {
      toast.error("Only Sigma rule files on GitHub can be opened this way.");
      return;
    }
    try {
      const workspace = workspaceStore.workspaceFromExample(ruleSeed(await fetchRule(raw), raw));
      const lists = workspace.fileStore().files.find((f) => f.type === "pipeline" && f.name === PLACEHOLDERS_FILE);
      if (lists) toast.info("Pipeline added for this rule", placeholderToast(workspace, lists.id));
    } catch (e) {
      console.error(e);
      toast.error(e instanceof Error ? e.message : "The rule did not load.");
    }
  },
  { immediate: true },
);

// Conversion and evaluation run for the workspace on screen, not for every saved one
onMounted(() =>
  watch(
    () => workspaceStore.currentWorkspace?.id,
    () => workspaceStore.currentWorkspace?.sigmaStore().start(),
    { immediate: true },
  ),
);

// A folder workspace is read when it comes on screen, and again when the reader returns to the tab
onMounted(() =>
  watch(
    () => workspaceStore.currentWorkspace?.id,
    () => connectFolder(workspaceStore.currentWorkspace),
    { immediate: true },
  ),
);
useEventListener("focus", () => refreshOnReturn(workspaceStore.currentWorkspace));
// Opened files bring the rules they count, and closed ones leave memory
watch(
  () => workspaceStore.currentWorkspace?.fileStore().openFiles.join(),
  () => followFiles(workspaceStore.currentWorkspace),
);

// Once a conversion ran, what it downloaded is stored for the next visit without a connection
onMounted(() =>
  watch(
    converterReady,
    (ready) => {
      if (!ready) return;
      const idle = window.requestIdleCallback ?? ((run: () => void) => setTimeout(run, 1500));
      idle(() => void syncOffline(getConverter()));
    },
    { immediate: true },
  ),
);

const hasData = computed(() => !!workspaceStore.currentWorkspace?.dataStore()?.current_data_frame);

// The lab panel takes the SIEM query's place while a test or VM file is open.
// Once shown it stays mounted, so the guest's terminal keeps its output.
const LabPanel = defineAsyncComponent(() => import("@/components/lab/LabPanel.vue"));
const labOpen = computed(() => ["test", "vm"].includes(workspaceStore.currentWorkspace?.fileStore().getActiveFile()?.type ?? ""));
const labSeen = ref(false);
watch(labOpen, (open) => open && (labSeen.value = true), { immediate: true });
// A phone shows the rule above its query, or one other pane
const isPhone = usePhone();
const phonePane = ref<PhonePane>("rule");
const isUpright = useMediaQuery("(orientation: portrait)");
// Opening a test or VM file is a request for the lab
watch(labOpen, (open) => (phonePane.value = open ? "lab" : phonePane.value === "lab" ? "rule" : phonePane.value), { immediate: true });
// A command or a problem that opens a pane brings it to the front
const PHONE_PANES: Partial<Record<PaneId, PhonePane>> = {
  files: "rule",
  editor: "rule",
  output: "rule",
  lab: "lab",
  data: "data",
  problems: "problems",
  inspector: "inspector",
};
watch(
  () => workbench.active,
  (pane) => pane && PHONE_PANES[pane] && (phonePane.value = PHONE_PANES[pane]),
);
watch(revealRequest, (request) => request && (phonePane.value = "rule"));

const { open: uploadData } = useDataUpload();
/** The empty Data pane, with the recordings that suit the rule. On a phone it is a tab */
const choosingData = ref(false);
function chooseData() {
  choosingData.value = true;
  setPane("data", true);
}
let uploading = false;
function openDataUpload() {
  uploading = true;
  uploadData();
}
// Data that was just loaded is meant to be seen
watch(
  () => workspaceStore.currentWorkspace?.dataStore()?.current_data_frame,
  (frame, before) => {
    if (!!frame === !!before) return;
    choosingData.value = false;
    if (!frame) return;
    workbench.open.data = true;
    // Not for data that came with the page or a workspace: the rule is read first
    if (uploading) phonePane.value = "data";
    uploading = false;
  },
);

// ── Panes ───────────────────────────────────────────────────────
provideProblems();
useFileHistory();
onMounted(restoreWorkbench);
const Inspector = defineAsyncComponent(() => import("@/components/workbench/Inspector.vue"));
// Beside three other panes the Inspector needs a wide window. In a narrower one it slides over them
const isWide = useMediaQuery("(min-width: 1280px)");
const inspectorDocked = computed(() => isWide.value && workbench.open.inspector);
const inspectorSheet = ref(false);
function toggleInspector() {
  if (isPhone.value) phonePane.value = phonePane.value === "inspector" ? "rule" : "inspector";
  else if (isWide.value) togglePane("inspector");
  else inspectorSheet.value = !inspectorSheet.value;
}
const dataOpen = computed(() => (hasData.value || choosingData.value) && workbench.open.data);
/** Sizes before anybody drags: the editor and the tables get the most room */
const rows = computed(() => {
  const share = { editor: 50, problems: workbench.open.problems ? 18 : 0, output: labOpen.value ? 45 : 24, data: dataOpen.value ? 34 : 0 };
  const total = share.editor + share.problems + share.output + share.data;
  return Object.fromEntries(Object.entries(share).map(([k, v]) => [k, (v / total) * 100])) as typeof share;
});
// The lab's terminal and steps need more height than a query
const outputPanel = ref<InstanceType<typeof ResizablePanel> & { getSize: () => number; resize: (size: number) => void }>();
watch(labOpen, async (open) => {
  await nextTick();
  if (open && (outputPanel.value?.getSize() ?? 100) < 45) moveLayout(() => outputPanel.value?.resize(45));
});

// Share dialog state
const LONG_LINK = 4000;
const shareDialogOpen = ref(false);
const shareUrl = ref("");
const { copy, copied, isSupported } = useClipboard({ source: shareUrl });

/** Links are made when they are asked for: compressing on every key press would be wasted work */
async function openShareDialog() {
  shareUrl.value = "";
  shareDialogOpen.value = true;
  shareUrl.value = await shareStore.generateShareableUrl(workspaceStore.currentWorkspace);
}

// Import workspace from URL
const importDialogOpen = ref(false);
const importUrl = ref("");
const importError = ref("");

async function handleImport() {
  importError.value = "";
  const raw = importUrl.value.trim();
  if (!raw) {
    importError.value = "Please enter a share URL.";
    return;
  }

  try {
    // Accept a full URL with a hash, or just the raw base64url hash
    let hash = raw;
    if (raw.includes("#")) {
      hash = raw.split("#")[1];
    }

    if (!hash) {
      importError.value = "Could not find a workspace hash in the provided URL.";
      return;
    }

    await workspaceStore.importWorkspace(hash);
    importDialogOpen.value = false;
  } catch (e) {
    importError.value = "Invalid workspace URL. Make sure you paste the full share link.";
  }
}

// Export: works from the header button and the overflow menu alike
const fs = computed(() => workspaceStore.currentWorkspace?.fileStore());
const bulkConvertOpen = ref(false);
const hasRules = computed(() => fs.value?.files.some((f) => f.type === "sigma" || f.type === "correlation") ?? false);

function exportFiles() {
  if (fs.value) exportWorkspace(fs.value.files, workspaceStore.currentWorkspace?.sigmaStore().selected_siem, labFiles(fs.value.files));
}

/** Rules of one directory, or null for all of them */
const bulkDir = ref<string | null>(null);
function convertAll(dir: string | null = null) {
  bulkDir.value = dir;
  bulkConvertOpen.value = true;
}

useStudioCommands({
  convertAll,
  exportFiles,
  share: openShareDialog,
  importLink: () => (importDialogOpen.value = true),
  uploadData: () => openDataUpload(),
  chooseData,
  inspectorOpen: () => inspectorDocked.value || inspectorSheet.value,
  toggleInspector,
});

// Header overflow.
// containerRef on the full row (no overflow-hidden) so ResizeObserver sees the real width.
// reservedWidth: SidebarTrigger 28px + Separator 1px + 2 gaps at 8px + grow spacer 0px
//   + overflow button 32px is handled by overflowButtonWidth separately.
// Items are split into left (siem, pipeline) and right (github, share, export) for rendering,
// but the composable treats them as a single flat list sorted by priority.
type HeaderItem = { id: string; priority: number };
// The SIEM picker is not an overflow item: it is the one control the page
// can't work without, and the ⋮ menu has no entry for it, so it is pinned and
// shrinks to fit instead (see the template).
const headerItems: HeaderItem[] = [
  { id: "pipeline", priority: 20 },
  { id: "docs", priority: 25 },
  { id: "share", priority: 40 },
  { id: "export", priority: 30 },
];

const {
  containerRef: headerRowRef,
  measurementRef: headerMeasureRef,
  setItemRef: setHeaderItemRef,
  visibleItems: visibleHeaderItems,
  overflowItems: overflowHeaderItems,
  hasOverflow: hasHeaderOverflow,
  // overflowButtonWidth: 32px (⋮ button) + 8px gap = 40 handled internally
  // reservedWidth: 0 — containerRef sits on the flex-1 zone that IS the available space
} = useOverflowItems(headerItems, { gap: 8, overflowButtonWidth: 32, reservedWidth: 0 });

// Function refs: string refs to destructured composable refs aren't seen as
// uses by the type checker.
const bindHeaderRow = (el: unknown) => (headerRowRef.value = el as HTMLElement | null);
const bindHeaderMeasure = (el: unknown) => (headerMeasureRef.value = el as HTMLElement | null);

const leftIds = new Set(["pipeline"]);
const rightIds = new Set(["docs", "share", "export"]);
const visibleLeft = computed(() => visibleHeaderItems.value.filter((i) => leftIds.has(i.id)));
const visibleRight = computed(() => visibleHeaderItems.value.filter((i) => rightIds.has(i.id)));
</script>

<template>
  <!--
    overflow-clip, not hidden: the header's measuring layer is wider than a
    phone, and a hidden overflow can still be scrolled (iOS did, to follow the
    caret), shifting the whole page sideways.
  -->
  <!-- contain: the shell stretches this box to the window, and nothing inside it (a long line, a wide table, a long list) may stretch it further -->
  <div
    class="flex flex-col w-full max-w-full overflow-clip bg-(--chassis) [contain:size]"
    data-test-id="studio"
    :data-sentry-mask="workspaceStore.currentWorkspace?.folder ? '' : undefined"
  >
    <div class="flex h-7 shrink-0 items-center border-b px-2 max-md:hidden [@media(max-height:500px)]:hidden">
      <MenuBar />
      <span class="mx-auto truncate px-4 text-xs text-muted-foreground">{{ workspaceStore.currentWorkspace?.name }}</span>
    </div>
    <!-- Header -->
    <header class="flex h-11 shrink-0 items-center">
      <!-- Outer row: fixed anchors + flex-1 overflow zone + fixed ⋮ button -->
      <div class="w-full flex items-center gap-2 px-2">
        <!-- Fixed anchors — not part of overflow measurement -->
        <SidebarTrigger class="shrink-0" />
        <Separator class="h-4! shrink-0" orientation="vertical" />

        <!-- Always visible; narrows on small phones rather than disappearing -->
        <div class="min-w-0 w-50 shrink">
          <SIEMSelector fluid />
        </div>

        <!-- Overflow zone — containerRef here gets the true available width -->
        <div :ref="bindHeaderRow" class="flex-1 flex items-center gap-2 min-w-0 relative">
          <!-- Hidden measurement layer -->
          <div :ref="bindHeaderMeasure" class="absolute invisible flex items-center gap-2 pointer-events-none" aria-hidden="true">
            <div :ref="(el) => setHeaderItemRef('pipeline', el as HTMLElement | null)"><PipelineSelector /></div>
            <div :ref="(el) => setHeaderItemRef('docs', el as HTMLElement | null)">
              <Button size="sm" variant="ghost"><BookOpen class="h-4 w-4 text-primary" />Docs</Button>
            </div>
            <div :ref="(el) => setHeaderItemRef('share', el as HTMLElement | null)"><ShareButton /></div>
            <div :ref="(el) => setHeaderItemRef('export', el as HTMLElement | null)"><ExportButton /></div>
          </div>

          <!-- Left group: selectors, start-aligned -->
          <template v-for="item in visibleLeft" :key="item.id">
            <PipelineSelector v-if="item.id === 'pipeline'" />
          </template>

          <!-- Spacer -->
          <div class="grow" />

          <!-- Right group: actions, end-aligned -->
          <template v-for="item in visibleRight" :key="item.id">
            <router-link v-if="item.id === 'docs'" to="/docs" data-test-id="header-docs">
              <Button size="sm" variant="ghost"><BookOpen class="h-4 w-4 text-primary" />Docs</Button>
            </router-link>
            <ShareButton v-else-if="item.id === 'share'" @click="openShareDialog" />
            <ExportButton v-else-if="item.id === 'export'" @convert-all="convertAll()" />
          </template>
        </div>
        <!-- end overflow zone -->

        <!-- Overflow dropdown — fixed outside the zone so it doesn't affect measurement -->
        <DropdownMenu v-if="hasHeaderOverflow">
          <DropdownMenuTrigger as-child>
            <Button size="sm" variant="ghost" class="h-8 w-8 p-0 shrink-0">
              <MoreVertical class="h-4 w-4" />
              <span class="sr-only">More options</span>
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" class="min-w-72">
            <!-- Pipeline renders as an inline selector, not a flat menu item -->
            <div v-if="overflowHeaderItems.some((i) => i.id === 'pipeline')" class="px-2 py-1.5">
              <p class="text-xs text-muted-foreground mb-1.5 px-1">Pipeline</p>
              <PipelineSelector :fluid="true" />
            </div>
            <DropdownMenuItem v-if="overflowHeaderItems.some((i) => i.id === 'docs')" as-child>
              <router-link to="/docs" class="flex items-center gap-2 cursor-pointer" data-test-id="menu-docs">
                <BookOpen class="h-4 w-4" />
                Docs
              </router-link>
            </DropdownMenuItem>
            <DropdownMenuItem v-if="overflowHeaderItems.some((i) => i.id === 'share')" @click="openShareDialog" class="flex items-center gap-2 cursor-pointer">
              <Share class="h-4 w-4" />
              Share
            </DropdownMenuItem>
            <DropdownMenuItem
              v-if="overflowHeaderItems.some((i) => i.id === 'export')"
              @click="exportFiles"
              :disabled="!fs?.files.length || !!workspaceStore.currentWorkspace?.folder"
              class="flex items-center gap-2 cursor-pointer"
            >
              <Download class="h-4 w-4" />
              Export workspace
            </DropdownMenuItem>
            <DropdownMenuItem
              v-if="overflowHeaderItems.some((i) => i.id === 'export')"
              @click="convertAll()"
              :disabled="!hasRules && !workspaceStore.currentWorkspace?.folder"
              class="flex items-center gap-2 cursor-pointer"
            >
              <ListChecks class="h-4 w-4" />
              Convert all rules…
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
        <Button
          size="icon"
          variant="ghost"
          class="size-8 shrink-0 max-sm:hidden"
          title="Inspector"
          aria-label="Show or hide the Inspector"
          :aria-pressed="inspectorDocked || inspectorSheet"
          @click="toggleInspector"
        >
          <PanelRight class="size-4" />
        </Button>
      </div>
    </header>

    <!-- relative: a pane that fills the window fills this box -->
    <div class="relative mx-1 mb-1 min-h-0 flex-1">
      <div v-if="isPhone" class="flex h-full min-h-0 flex-col" data-test-id="studio-phone-panes">
        <ResizablePanelGroup
          v-show="phonePane === 'rule'"
          :key="`${isUpright}${layoutVersion.n}`"
          :auto-save-id="isUpright ? 'studio-phone' : 'studio-phone-wide'"
          :direction="isUpright ? 'vertical' : 'horizontal'"
          class="min-h-0 flex-1"
        >
          <ResizablePanel id="phone-rule" :order="1" :default-size="60" :min-size="20" class="min-h-0"><Editor @convert="convertAll" /></ResizablePanel>
          <template v-if="!labOpen">
            <ResizableHandle id="phone-gap" class="pane-gap" />
            <ResizablePanel id="phone-query" :order="2" :default-size="40" :min-size="15" class="flex min-h-0 flex-col"><SiemOutputQuery /></ResizablePanel>
          </template>
        </ResizablePanelGroup>
        <LabPanel v-if="labSeen" v-show="phonePane === 'lab'" />
        <DataView v-if="hasData" v-show="phonePane === 'data'" class="min-h-0 w-full flex-1" />
        <DataView v-else-if="phonePane === 'data'" class="min-h-0 w-full flex-1" />
        <ProblemsPanel v-if="phonePane === 'problems'" />
        <Pane v-if="phonePane === 'inspector'" id="inspector" title="Inspector" :icon="PhMagnifyingGlassPlus"><Inspector /></Pane>
      </div>
      <ResizablePanelGroup v-else :key="layoutVersion.n" auto-save-id="studio-columns" direction="horizontal" class="h-full min-h-0">
        <ResizablePanel id="main" :order="1" :default-size="inspectorDocked ? 76 : 100" :min-size="40" class="min-h-0">
          <ResizablePanelGroup auto-save-id="studio-rows-4" direction="vertical" class="h-full min-h-0">
            <ResizablePanel id="editor-row" :order="1" :default-size="rows.editor" :min-size="15" class="min-h-0">
              <Editor @convert="convertAll" />
            </ResizablePanel>

            <template v-if="workbench.open.problems">
              <ResizableHandle id="problems-gap" class="pane-gap" />
              <ResizablePanel id="problems-row" :order="2" :default-size="rows.problems" :min-size="8" class="min-h-0"><ProblemsPanel /></ResizablePanel>
            </template>

            <ResizableHandle id="output-gap" class="pane-gap" />
            <ResizablePanel id="output-row" ref="outputPanel" :order="3" :default-size="rows.output" :min-size="10" class="flex min-h-0 flex-col">
              <SiemOutputQuery v-show="!labOpen" />
              <LabPanel v-if="labSeen" v-show="labOpen" />
            </ResizablePanel>

            <template v-if="dataOpen">
              <ResizableHandle id="data-gap" class="pane-gap" />
              <ResizablePanel id="data-row" :order="4" :default-size="rows.data" :min-size="10" class="min-h-0"
                ><DataView @close="choosingData = false"
              /></ResizablePanel>
            </template>
            <!-- Without data there is nothing to show, so its pane is one line. With no file open the editor offers the same -->
            <div v-else-if="!hasData && fs?.openFiles.length" class="mt-1 flex h-9 shrink-0 gap-px text-[13px] font-medium" data-test-id="upload-data">
              <button
                v-for="[label, icon, act] in [
                  ['Upload events to match', PhUploadSimple, openDataUpload],
                  ['Use an attack recording', PhMonitorPlay, chooseData],
                ] as const"
                :key="label"
                type="button"
                class="flex flex-1 items-center justify-center gap-2 bg-(--pane-bar) first:rounded-l-sm last:rounded-r-sm hover:bg-(--pane-bar-active)"
                @click="act()"
              >
                <component :is="icon" weight="duotone" class="size-4.5 text-primary" />{{ label }}
              </button>
            </div>
          </ResizablePanelGroup>
        </ResizablePanel>

        <template v-if="inspectorDocked">
          <ResizableHandle id="inspector-gap" class="pane-gap" />
          <ResizablePanel id="inspector" :order="2" :default-size="24" :min-size="16" :max-size="45" class="min-h-0">
            <Pane id="inspector" title="Inspector" :icon="PhMagnifyingGlassPlus" can-maximise closable @close="setPane('inspector', false)"><Inspector /></Pane>
          </ResizablePanel>
        </template>
      </ResizablePanelGroup>
    </div>
    <PhoneTabs v-if="isPhone" v-model="phonePane" :lab="labOpen" />
    <StatusBar v-else />

    <Sheet v-model:open="inspectorSheet">
      <SheetContent side="right" class="w-96 gap-0 p-0 [&>button]:hidden" :data-sentry-mask="workspaceStore.currentWorkspace?.folder ? '' : undefined">
        <SheetTitle class="sr-only">Inspector</SheetTitle>
        <SheetDescription class="sr-only">The active rule beside SigmaHQ, Labs and the handbook</SheetDescription>
        <Pane id="inspector" title="Inspector" :icon="PhMagnifyingGlassPlus" closable @close="inspectorSheet = false"><Inspector /></Pane>
      </SheetContent>
    </Sheet>

    <!-- Import Workspace Dialog -->
    <Dialog v-model:open="importDialogOpen">
      <DialogContent class="sm:max-w-[425px]">
        <DialogHeader>
          <DialogTitle>Import workspace</DialogTitle>
          <DialogDescription class="sr-only">Import from a share link</DialogDescription>
        </DialogHeader>
        <div class="flex flex-col gap-3">
          <div class="flex flex-col gap-1.5">
            <Label for="import-url">Share URL</Label>
            <Input id="import-url" v-model="importUrl" placeholder="https://detection.studio/#..." @keydown.enter="handleImport" />
            <p v-if="importError" class="text-xs text-destructive">{{ importError }}</p>
          </div>
          <Button class="w-full" @click="handleImport"> Import workspace </Button>
        </div>
      </DialogContent>
    </Dialog>

    <!-- Share Dialog for mobile dropdown -->
    <Dialog v-model:open="shareDialogOpen">
      <DialogContent class="sm:max-w-[425px]" data-test-id="share-dialog">
        <DialogHeader>
          <DialogTitle>Share workspace</DialogTitle>
          <DialogDescription>
            <template v-if="workspaceStore.currentWorkspace?.folder"
              >Includes the open files and the filters and pipelines that apply, not the rest of the folder.</template
            >
            <template v-else>Includes files and settings, not sample data.</template>
          </DialogDescription>
        </DialogHeader>
        <div class="flex flex-col gap-2">
          <Label for="share-url">Link</Label>
          <Input id="share-url" :model-value="shareUrl" readonly @focus="($event.target as HTMLInputElement).select()" />
          <p v-if="shareUrl.length > LONG_LINK" class="text-xs text-muted-foreground">
            The link is {{ shareUrl.length.toLocaleString("en") }} characters long, and some chat and mail apps cut links that long. Share fewer files, or send
            an export.
          </p>
          <Button v-if="isSupported" :disabled="!shareUrl" variant="outline" @click="copy()">{{ copied ? "Copied" : "Copy" }}</Button>
          <p v-else class="text-sm text-muted-foreground">This browser cannot copy for you. Select the link and copy it.</p>
        </div>
      </DialogContent>
    </Dialog>
    <BulkConvertDialog v-model:open="bulkConvertOpen" :dir="bulkDir" />
    <FolderDialogs />
    <DeletedFilesDialog />
  </div>
</template>

<style>
/* Remove active line styling from SIEM query editor - only custom CSS we need to keep */
[data-pane="output"] .pce-line.active-line:after {
  content: none;
}
</style>
