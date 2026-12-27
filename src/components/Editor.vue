<script lang="ts" setup>
import { X } from "lucide-vue-next";
import { PhClockCounterClockwise, PhFiles, PhPencilSimpleLine } from "@phosphor-icons/vue";
import { TabsList, TabsTrigger } from "reka-ui";
import Pane from "@/components/workbench/Pane.vue";
import { layoutVersion, moveLayout, setPane, workbench } from "@/composables/useWorkbench";
import PrismEditor from "./PrismEditor.vue";
import { ResizableHandle, ResizablePanel, ResizablePanelGroup } from "@/components/ui/resizable";
import { Tabs, TabsContent } from "@/components/ui/tabs";
import FileList from "./FileList.vue";
import PipelineProblems from "./PipelineProblems.vue";
import { computed, type ComputedRef, defineAsyncComponent, nextTick, ref, watch } from "vue";
import { fileHistory, showHistory } from "@/composables/useFileHistory";
import { unsavedFiles } from "@/lib/folder/session";
import { revealRequest } from "@/lib/reveal";
import { useWorkspaceStore } from "@/stores/WorkspaceStore";
import { breakpointsTailwind, useBreakpoints } from "@vueuse/core";
import { useAppColorMode } from "@/composables/useAppColorMode";

const FileHistory = defineAsyncComponent(() => import("@/components/workbench/FileHistory.vue"));

const emit = defineEmits<{ convert: [dir: string] }>();

const workspace = useWorkspaceStore();
const fs = computed(() => workspace.currentWorkspace!.fileStore());
const sigma = computed(() => workspace.currentWorkspace?.sigmaStore());

// Only a folder on disk has something to save to
const unsaved = computed(() => new Set(unsavedFiles(workspace.currentWorkspace).map((f) => f.id)));

const breakpoints = useBreakpoints(breakpointsTailwind);
const isDesktop: ComputedRef<boolean> = breakpoints.greaterOrEqual("md");

// A phone has no room for both: the list opens to pick a file, and is not remembered
const phoneFiles = ref(false);
const filesOpen = computed(() => (isDesktop.value ? workbench.open.files : phoneFiles.value));
function showFiles(open: boolean) {
  if (isDesktop.value) setPane("files", open);
  else moveLayout(() => (phoneFiles.value = open));
}

// Use separate auto-save IDs for desktop/mobile to avoid constraint conflicts
// when persisted layout sizes violate different min/max constraints
const autoSaveId = computed(() => (isDesktop.value ? "editor-desktop" : "editor-mobile"));

const { isDark } = useAppColorMode();
// Editor instances by file, so problems can move the cursor
type EditorHandle = { goToLine: (line: number) => boolean; selectValue: (key: string) => boolean };
const editors = new Map<string, EditorHandle>();
function bindEditor(fileId: string, el: unknown) {
  if (el) editors.set(fileId, el as EditorHandle);
  else editors.delete(fileId);
}

// Quick actions open a file and select the value to change
watch(revealRequest, async (request) => {
  if (!request) return;
  revealRequest.value = null;
  // On a phone the file list takes most of the width: make room to type
  phoneFiles.value = false;
  fileHistory.open = false;
  fs.value.openFile(request.fileId);
  // The tab's editor mounts and takes the new content over a few frames
  for (let i = 0; i < 20; i++) {
    await nextTick();
    await new Promise((r) => requestAnimationFrame(r));
    const editor = editors.get(request.fileId);
    if ("line" in request ? editor?.goToLine(request.line) : editor?.selectValue(request.key)) return;
  }
});

// Opening a file on a phone hands the width to the editor
watch(
  () => fs.value.currentlyOpenFileId,
  async (id) => {
    phoneFiles.value = false;
    if (!id) fileHistory.open = false;
    await nextTick();
    document.querySelector('.editor-tabs [data-state="active"]')?.scrollIntoView({ block: "nearest", inline: "nearest" });
  },
);

const editorBg = computed(() => (isDark.value ? "#0D1116" : "#f6f8fa"));
</script>

<template>
  <div class="flex h-full min-h-0 w-full flex-1 flex-col">
    <!-- A narrow screen has no room for both: the list covers the panes until a file is picked -->
    <div v-if="filesOpen && !isDesktop" class="absolute inset-0 z-20 flex flex-col bg-(--chassis)">
      <FileList class="min-h-0 flex-1" @close="showFiles(false)" @convert="(dir) => emit('convert', dir)" />
    </div>
    <ResizablePanelGroup
      v-show="isDesktop || !filesOpen"
      :key="layoutVersion.n"
      :auto-save-id="autoSaveId"
      class="h-full w-full min-h-0 flex-1"
      direction="horizontal"
    >
      <template v-if="filesOpen && isDesktop">
        <ResizablePanel id="files" :order="1" :default-size="20" :max-size="40" :min-size="12">
          <FileList @close="showFiles(false)" @convert="(dir) => emit('convert', dir)" />
        </ResizablePanel>
        <ResizableHandle id="files-gap" class="pane-gap" />
      </template>
      <ResizablePanel id="editor" :order="2" :default-size="isDesktop ? 80 : 100" class="h-full min-h-0 overflow-hidden">
        <Tabs :model-value="fs.currentlyOpenFileId ?? undefined" class="contents" @update:model-value="(id) => (fs.currentlyOpenFileId = String(id))">
          <Pane id="editor" title="Editor" :icon="PhPencilSimpleLine" can-maximise>
            <template #bar>
              <button v-if="!filesOpen" type="button" class="pane-button" title="Show the files" aria-label="Show the files" @click="showFiles(true)">
                <PhFiles />
              </button>
              <!-- The files take the bar: each is a tab, as in the editors people come from -->
              <TabsList class="editor-tabs" aria-label="Open files">
                <!-- The close button lives inside the tab, so the tab can't be a <button> itself -->
                <TabsTrigger v-for="fileId in fs.openFiles" :key="fileId" :value="fileId" as-child>
                  <span class="group/tab" @auxclick.middle.prevent="fs.closeFile(fileId)">
                    <span
                      v-if="sigma.active_sigma_rule_file_id === fileId"
                      class="size-1.5 shrink-0 bg-(--pane-accent)"
                      title="The rule being converted"
                      aria-hidden="true"
                    ></span>
                    {{ fs.files.find((f) => f.id === fileId)?.name }}
                    <span v-if="unsaved.has(fileId)" class="size-1.5 shrink-0 rounded-full bg-foreground/60"><span class="sr-only">Unsaved edits</span></span>
                    <button
                      type="button"
                      class="rounded-xs p-0.5 pointer-coarse:p-2 opacity-0 group-hover/tab:opacity-70 group-data-[state=active]/tab:opacity-70 hover:bg-foreground/10 hover:opacity-100! focus-visible:opacity-100"
                      @click.stop="fs.closeFile(fileId)"
                    >
                      <X class="size-3" />
                      <span class="sr-only">Close</span>
                    </button>
                  </span>
                </TabsTrigger>
              </TabsList>
            </template>

            <template #actions>
              <button
                v-if="fs.openFiles.length"
                type="button"
                class="pane-button"
                :class="fileHistory.open && 'bg-foreground/10 text-foreground!'"
                title="History of the file"
                aria-label="History of the file"
                :aria-pressed="fileHistory.open"
                @click="showHistory(!fileHistory.open)"
              >
                <PhClockCounterClockwise />
              </button>
            </template>
            <FileHistory v-if="fileHistory.open" />
            <!-- Kept while the history is open, with its cursor and scroll position -->
            <div v-show="!fileHistory.open" class="flex min-h-0 flex-1 flex-col">
              <TabsContent
                v-for="fileId in fs.openFiles"
                :key="fileId"
                :style="{ backgroundColor: editorBg }"
                :value="fileId"
                class="mt-0! flex min-h-0 flex-1 flex-col"
              >
                <PrismEditor
                  :ref="(el) => bindEditor(fileId, el)"
                  v-model="fs.files.find((f) => f.id === fileId)!.content"
                  :insert-spaces="true"
                  :line-numbers="true"
                  :enable-autocompletion="true"
                  class="text-xs md:text-sm flex-1 min-h-0 w-full overflow-auto"
                  language="yaml"
                  @update:modelValue="(content) => fs.updateFile(fileId, content)"
                />
                <PipelineProblems
                  v-if="fs.files.find((f) => f.id === fileId)?.type === 'pipeline'"
                  :content="fs.files.find((f) => f.id === fileId)!.content"
                  @go-to-line="(line) => editors.get(fileId)?.goToLine(line)"
                />
              </TabsContent>
              <p v-if="!fs.openFiles.length" class="m-auto px-6 text-center text-sm text-muted-foreground">Open a file from the list, or make a new one.</p>
            </div>
          </Pane>
        </Tabs>
      </ResizablePanel>
    </ResizablePanelGroup>
  </div>
</template>

<style>
/* PrismEditor styles */
.prism-code-editor {
  height: 100%;
  max-width: 100%;
  overflow-y: auto;
  overflow-x: auto;
}

.prism-code-editor > * {
  padding-bottom: 2.5rem;
}

/* File tabs, drawn into the pane's bar */
.editor-tabs {
  display: flex;
  min-width: 0;
  flex: 1;
  align-self: stretch;
  overflow-x: auto;
  scrollbar-width: none;
}
.editor-tabs > [role="tab"] {
  position: relative;
  display: flex;
  flex-shrink: 0;
  cursor: pointer;
  align-items: center;
  gap: 6px;
  border-right: 1px solid var(--border);
  padding: 0 4px 0 10px;
  white-space: nowrap;
}
.editor-tabs > [role="tab"]:first-child {
  border-left: 1px solid var(--border);
}
.editor-tabs > [role="tab"]:hover {
  color: var(--foreground);
}
.editor-tabs > [role="tab"][data-state="active"] {
  background: var(--code-tab);
  color: var(--foreground);
}
</style>
