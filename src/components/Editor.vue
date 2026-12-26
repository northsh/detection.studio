<script lang="ts" setup>
import { PanelRightClose, PanelRightOpen, X } from "lucide-vue-next";

import { Button } from "@/components/ui/button";
import PrismEditor from "./PrismEditor.vue";
import { ResizableHandle, ResizablePanel, ResizablePanelGroup } from "@/components/ui/resizable";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import FileList from "./FileList.vue";
import PipelineProblems from "./PipelineProblems.vue";
import { ScrollArea, ScrollBar } from "@/components/ui/scroll-area";
import { computed, type ComputedRef, nextTick, ref, watch } from "vue";
import { unsavedFiles } from "@/lib/folder/session";
import { revealRequest } from "@/lib/reveal";
import { useWorkspaceStore } from "@/stores/WorkspaceStore";
import { breakpointsTailwind, useBreakpoints, useElementSize, useWindowSize } from "@vueuse/core";
import { useAppColorMode } from "@/composables/useAppColorMode";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { SplitterPanel } from "reka-ui";

const emit = defineEmits<{ convert: [dir: string] }>();

const workspace = useWorkspaceStore();
const fs = computed(() => workspace.currentWorkspace!.fileStore());
const sigma = computed(() => workspace.currentWorkspace?.sigmaStore());

// Only a folder on disk has something to save to
const unsaved = computed(() => new Set(unsavedFiles(workspace.currentWorkspace).map((f) => f.id)));

/**
 * File Store Panel
 */
const fileStorePanelRef = ref<InstanceType<typeof SplitterPanel>>();
const tabsContainerRef = ref(null);
const { height: tabsHeight } = useElementSize(tabsContainerRef);
const { height: windowHeight } = useWindowSize();

// Calculate dynamic max height for editor content
const editorMaxHeight = computed(() => {
  // Calculate remaining height: window height - header (3.5rem) - tabs height - small buffer
  return `calc(${windowHeight.value}px - 3.5rem - ${tabsHeight.value}px - 1rem)`;
});

const breakpoints = useBreakpoints(breakpointsTailwind);
const isDesktop: ComputedRef<boolean> = breakpoints.greaterOrEqual("md");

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
  if (!isDesktop.value) fileStorePanelRef.value?.collapse();
  fs.value.openFile(request.fileId);
  // The tab's editor mounts and takes the new content over a few frames
  for (let i = 0; i < 20; i++) {
    await nextTick();
    await new Promise((r) => requestAnimationFrame(r));
    const editor = editors.get(request.fileId);
    if ("line" in request ? editor?.goToLine(request.line) : editor?.selectValue(request.key)) return;
  }
});

// On a phone the file list and the editor cannot share the width: opening a file hands it to the editor
watch(
  () => [fs.value.currentlyOpenFileId, fileStorePanelRef.value] as const,
  ([open, panel]) => {
    if (open && panel && !isDesktop.value) panel.collapse();
  },
  { flush: "post" },
);

const editorBg = computed(() => (isDark.value ? "#0D1116" : "#f6f8fa"));
</script>

<template>
  <ResizablePanelGroup :auto-save-id="autoSaveId" class="h-full w-full min-h-0 flex-1 rounded-lg border" direction="horizontal">
    <ResizablePanel ref="fileStorePanelRef" :default-size="isDesktop ? 20 : 60" :max-size="isDesktop ? 30 : 90" :min-size="isDesktop ? 20 : 60" collapsible>
      <FileList @convert="(dir) => emit('convert', dir)" />
    </ResizablePanel>
    <ResizableHandle with-handle />
    <ResizablePanel :default-size="isDesktop ? 80 : 40" as-child class="h-full min-h-0 overflow-hidden">
      <Tabs :model-value="fs.currentlyOpenFileId ?? undefined" class="" @update:model-value="(id) => (fs.currentlyOpenFileId = String(id))">
        <div class="flex items-center">
          <Button
            v-if="fileStorePanelRef?.isCollapsed"
            class="flex items-center gap-2 rounded-lg"
            size="icon"
            variant="secondary"
            @click="fileStorePanelRef?.expand()"
          >
            <PanelRightClose class="h-4 w-4" />
          </Button>
          <Button
            v-if="fileStorePanelRef?.isExpanded"
            class="flex items-center gap-2 rounded-lg"
            size="icon"
            variant="ghost"
            @click="fileStorePanelRef?.collapse()"
          >
            <PanelRightOpen class="h-4 w-4" />
          </Button>

          <ScrollArea class="w-full">
            <div class="w-full relative h-10">
              <TabsList class="flex items-center absolute h-10 border-none bg-transparent">
                <template v-for="fileId in fs.openFiles" :key="fileId">
                  <!--
                    as-child needs exactly one element: it becomes the tab (role="tab",
                    click/keyboard handling). The close button lives inside it, so the
                    tab can't be a <button> itself.
                  -->
                  <TabsTrigger :value="fileId" as-child class="flex-none h-8 gap-2 cursor-pointer select-none">
                    <span>
                      {{ fs.files.find((f) => f.id === fileId)?.name }}
                      <span v-if="unsaved.has(fileId)" class="size-2 rounded-full bg-foreground/60"><span class="sr-only">Unsaved edits</span></span>
                      <Tooltip>
                        <TooltipTrigger>
                          <span v-if="sigma.active_sigma_rule_file_id === fileId" class="block rounded-full bg-sky-500 h-2 w-2"></span>
                        </TooltipTrigger>
                        <TooltipContent align="start" side="bottom">
                          <p>Active Sigma Rule</p>
                        </TooltipContent>
                      </Tooltip>
                      <button
                        class="ml-2 rounded-sm opacity-70 ring-offset-background transition-opacity hover:opacity-100 focus:outline-hidden focus:ring-2 focus:ring-ring focus:ring-offset-2"
                        @click.stop="fs.closeFile(fileId)"
                      >
                        <X class="h-4 w-4" />
                        <span class="sr-only">Close</span>
                      </button>
                    </span>
                  </TabsTrigger>
                </template>
              </TabsList>
            </div>
            <ScrollBar orientation="horizontal" />
          </ScrollArea>
        </div>

        <TabsContent
          v-for="fileId in fs.openFiles"
          :key="fileId"
          :style="{ maxHeight: editorMaxHeight, backgroundColor: editorBg }"
          :value="fileId"
          class="mt-0! flex-1 min-h-0 flex flex-col"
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
      </Tabs>
    </ResizablePanel>
  </ResizablePanelGroup>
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

/* Layout container styles */
.ResizablePanelGroup {
  max-width: 100%;
  overflow: hidden;
  display: flex;
  flex-direction: column;
  min-height: 0;
  flex: 1;
}

.ResizablePanel {
  max-width: 100%;
  overflow: hidden;
  display: flex;
  flex-direction: column;
  min-height: 0;
}

/* Tabs container styles */
.Tabs {
  display: flex;
  flex-direction: column;
  height: 100%;
  width: 100%;
  min-height: 0;
  overflow: hidden;
}

.Tabs > :nth-child(2) {
  flex: 1;
  min-height: 0;
  display: flex;
  flex-direction: column;
  overflow: hidden;
}

/* Tabs list styles */
.TabsList {
  width: 100%;
  display: flex;
  flex-wrap: wrap;
  gap: 0.25rem;
  padding: 0.25rem;
  background-color: transparent;
  border: none;
}

/* Tab item styles */
.TabsTrigger {
  height: 2rem;
  border-radius: 0.25rem;
  padding: 0 0.5rem;
  font-size: 0.75rem;
  line-height: 1rem;
  shrink: 0;
}

/* Tab content styles */
.TabsContent {
  flex: 1;
  min-height: 0;
  display: flex;
  flex-direction: column;
  overflow: hidden;
  position: relative;
}
</style>
