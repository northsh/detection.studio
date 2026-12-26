<script lang="ts" setup>
import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { Button } from "@/components/ui/button";
import Editor from "@/components/Editor.vue";
import { BookOpen, Github, MoreVertical, Share, Download, PlusIcon, ListChecks } from "lucide-vue-next";
import { useWorkspaceStore } from "@/stores/WorkspaceStore.ts";
import { computed, onMounted } from "vue";
import ShareButton from "@/components/ShareWorkspaceButton.vue";
import DataView from "@/components/DataView.vue";
import SIEMSelector from "@/components/SIEMSelector.vue";
import PipelineSelector from "@/components/PipelineSelector.vue";
import { useEventListener, useMediaQuery } from "@vueuse/core";
import { useDataUpload } from "@/composables/useDataUpload";
import { useOverflowItems } from "@/composables/useOverflowItems";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";

import { ResizableHandle, ResizablePanel, ResizablePanelGroup } from "@/components/ui/resizable";
import { Sheet, SheetClose, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle, SheetTrigger } from "@/components/ui/sheet";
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
import { Badge } from "@/components/ui/badge";
import { useRoute, useRouter } from "vue-router";
import { watch } from "vue";
import { toast } from "vue-sonner";
import { openExampleLink } from "@/lib/openDocsExample";
import FolderDialogs from "@/components/FolderDialogs.vue";
import ProblemsPanel from "@/components/ProblemsPanel.vue";
import { useStudioCommands } from "@/composables/useStudioCommands";
import { converterReady, getConverter } from "@/lib/sigmaEngine";
import { syncOffline } from "@/lib/offline";
import { connectFolder, followFiles, refreshOnReturn } from "@/lib/folder/session";
import { fetchRule, rawRuleUrl, ruleSeed } from "@/lib/githubRule";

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
      workspaceStore.workspaceFromExample(ruleSeed(await fetchRule(raw), raw));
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
// With sample data or the lab the lower half holds tables, so it opens taller
const tall = computed(() => hasData.value || labSeen.value);

// A phone has room for one pane under the editor: the query (or the lab) and the data take turns
const isPhone = useMediaQuery("(max-width: 639px)");
const phonePane = ref<"output" | "data">("output");
// New data comes to the front, but a lab run's events wait behind its verdict
watch(hasData, (has) => (phonePane.value = has && !labOpen.value ? "data" : "output"), { immediate: true });
// Opening a test or VM file is a request for the lab
watch(labOpen, (open) => open && (phonePane.value = "output"));

const openDataUpload = useDataUpload();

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
  { id: "github", priority: 10 },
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
const rightIds = new Set(["docs", "github", "share", "export"]);
const visibleLeft = computed(() => visibleHeaderItems.value.filter((i) => leftIds.has(i.id)));
const visibleRight = computed(() => visibleHeaderItems.value.filter((i) => rightIds.has(i.id)));
</script>

<template>
  <!--
    overflow-clip, not hidden: the header's measuring layer is wider than a
    phone, and a hidden overflow can still be scrolled (iOS did, to follow the
    caret), shifting the whole page sideways.
  -->
  <!-- contain: a long line in the editor or a wide table must not widen the page past the sidebar -->
  <div
    class="flex flex-col h-screen w-full max-w-full overflow-clip [contain:inline-size]"
    data-test-id="studio"
    :data-sentry-mask="workspaceStore.currentWorkspace?.folder ? '' : undefined"
  >
    <!-- Header -->
    <header class="flex h-14 shrink-0 items-center">
      <!-- Outer row: fixed anchors + flex-1 overflow zone + fixed ⋮ button -->
      <div class="w-full flex items-center gap-2 px-4">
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
            <div :ref="(el) => setHeaderItemRef('github', el as HTMLElement | null)">
              <Button size="sm" variant="ghost"><Github class="h-4 w-4 text-primary" />GitHub</Button>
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
            <a v-else-if="item.id === 'github'" href="https://github.com/northsh/detection.studio/" target="_blank">
              <Button size="sm" variant="ghost"><Github class="h-4 w-4 text-primary" />GitHub</Button>
            </a>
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
            <DropdownMenuItem v-if="overflowHeaderItems.some((i) => i.id === 'github')" as-child>
              <a href="https://github.com/northsh/detection.studio/" target="_blank" class="flex items-center gap-2 cursor-pointer">
                <Github class="h-4 w-4" />
                GitHub
              </a>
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
      </div>
    </header>

    <!-- Main Content - Flexbox layout with three sections -->
    <div class="flex flex-col flex-1 h-[calc(100vh-3.5rem)] max-h-[calc(100vh-3.5rem)] min-h-0 w-full overflow-hidden">
      <!-- Use ResizablePanelGroup for vertical layout -->
      <!-- With sample data the lower half holds a table, so it opens taller and remembers its own size -->
      <ResizablePanelGroup
        :key="tall ? 'data' : 'plain'"
        :auto-save-id="tall ? 'studio-rows-data' : 'studio-bottom'"
        class="h-full min-h-0 w-full"
        direction="vertical"
      >
        <ResizablePanel :default-size="tall ? (labSeen ? 40 : 50) : 70" :min-size="20" class="p-1 min-h-0 flex flex-col">
          <div class="h-full w-full overflow-hidden flex flex-col">
            <Editor @convert="convertAll" />
            <ProblemsPanel />
          </div>
        </ResizablePanel>

        <!-- Resize Handle -->
        <ResizableHandle with-handle />

        <!-- Bottom Section - Takes ~40% of the space -->
        <ResizablePanel :default-size="tall ? (labSeen ? 60 : 50) : 30" :min-size="10" class="p-1 min-h-0 flex flex-col">
          <div v-if="isPhone" class="flex h-full min-h-0 w-full flex-col gap-1" data-test-id="studio-phone-panes">
            <div v-if="hasData" class="flex shrink-0 gap-1 rounded-md bg-muted p-0.5 text-xs" role="tablist">
              <button
                v-for="pane in ['output', 'data'] as const"
                :key="pane"
                role="tab"
                :aria-selected="phonePane === pane"
                class="h-7 flex-1 rounded px-2"
                :class="phonePane === pane ? 'bg-background font-medium shadow-sm' : 'text-muted-foreground'"
                @click="phonePane = pane"
              >
                {{ pane === "data" ? "Sample data" : labOpen ? "Lab" : "Query" }}
              </button>
            </div>
            <div v-show="!hasData || phonePane === 'output'" class="flex min-h-0 flex-1 flex-col">
              <SiemOutputQuery v-show="!labOpen" class="border" />
              <LabPanel v-if="labSeen" v-show="labOpen" />
            </div>
            <DataView v-if="hasData" v-show="phonePane === 'data'" class="min-h-0 w-full flex-1 border" />
            <Button v-else variant="outline" size="sm" class="shrink-0 text-xs" @click="openDataUpload()"
              ><PlusIcon class="size-3.5" />Upload sample data</Button
            >
          </div>

          <!-- Nested ResizablePanelGroup for the bottom section -->
          <ResizablePanelGroup v-else auto-save-id="studio-output-data" class="h-full min-h-0 w-full" direction="vertical">
            <!-- SIEM Query Output - Compact - Takes only 35% -->
            <ResizablePanel
              :default-size="hasData ? (labSeen ? 50 : 30) : 100"
              :max-size="!hasData ? 100 : labOpen ? 90 : 50"
              :min-size="15"
              class="min-h-0 flex flex-col"
            >
              <SiemOutputQuery v-show="!labOpen" class="border" />
              <LabPanel v-if="labSeen" v-show="labOpen" />
            </ResizablePanel>

            <!-- Resize Handle + DataView panel: only when data is loaded -->
            <template v-if="hasData">
              <ResizableHandle with-handle class="my-1" />
              <ResizablePanel :default-size="70" :min-size="10" class="min-h-0 flex flex-col">
                <DataView class="h-full w-full border" />
              </ResizablePanel>
            </template>

            <!-- Upload button: when no data is loaded -->
            <button
              v-else
              class="mx-1 mb-1 mt-1 h-12 w-full rounded-lg bg-gradient-to-t from-muted to-muted/60 border border-muted-foreground/10 flex items-center justify-center gap-2 text-sm text-muted-foreground hover:text-foreground hover:from-muted hover:to-muted/40 transition-colors cursor-pointer"
              @click="openDataUpload()"
            >
              <PlusIcon class="h-3.5 w-3.5" />
              Upload Sample Data
              <Badge variant="default">New</Badge>
            </button>
          </ResizablePanelGroup>
        </ResizablePanel>
      </ResizablePanelGroup>
    </div>

    <!-- Mobile View Sheet for small viewports -->
    <Sheet v-if="false" side="bottom">
      <SheetTrigger as-child>
        <Button class="md:hidden fixed bottom-4 right-4 z-50" variant="outline"> View Sample Data </Button>
      </SheetTrigger>
      <SheetContent>
        <SheetHeader>
          <SheetTitle>SIEM Sample Data</SheetTitle>
          <SheetDescription> Examine sample data to test your SIEM queries </SheetDescription>
        </SheetHeader>
        <div class="py-4">
          <DataView />
        </div>
        <SheetFooter>
          <SheetClose as-child>
            <Button type="button"> Close </Button>
          </SheetClose>
        </SheetFooter>
      </SheetContent>
    </Sheet>

    <!-- Import Workspace Dialog -->
    <Dialog v-model:open="importDialogOpen">
      <DialogContent class="sm:max-w-[425px]">
        <DialogHeader>
          <DialogTitle>Import workspace</DialogTitle>
          <DialogDescription> Paste a detection.studio share URL to import a workspace into your session. </DialogDescription>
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
              >The link holds the text of the open files, and of the filters and pipelines that apply. Other files in the folder stay out of it.</template
            >
            <template v-else>The link holds the workspace's files and settings. Sample data stays out of it.</template>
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
  </div>
</template>

<style>
/* Remove active line styling from SIEM query editor - only custom CSS we need to keep */
#siem-query-editor .pce-line.active-line:after {
  content: none;
}
</style>
