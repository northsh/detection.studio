<script lang="ts" setup>
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuSub,
  DropdownMenuSubContent,
  DropdownMenuSubTrigger,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Files, Filter, FlaskConical, Folder, Plus, Save, Server, TextCursor, Trash, Workflow } from "lucide-vue-next";
import { pipelineExampleIcon } from "@/templates/pipelines/icons";
import { computed, ref } from "vue";
import LabAtomicDialog from "@/components/lab/LabAtomicDialog.vue";
import { LAB_EXAMPLES } from "@/composables/useStudioLab";
import { TEST_TEMPLATE, VM_TEMPLATE } from "@/lib/lab/files";
import { useNewFile } from "@/composables/useNewFile";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@/components/ui/tooltip";
import FileListItem from "./FileListItem.vue";
import FolderTree from "./FolderTree.vue";
import { askToMove, deleteRequest, saveFile, unsavedFiles } from "@/lib/folder/session";
import { useWorkspaceStore } from "@/stores/WorkspaceStore";
import SigmaLogo from "@/images/sigma.svg?component";
import { DropdownMenuPortal } from "reka-ui";

/**
 * Editing Focus
 */

const workspace = useWorkspaceStore();
const fs = computed(() => workspace.currentWorkspace?.fileStore());
const emit = defineEmits<{ convert: [dir: string] }>();
const unsaved = computed(() => unsavedFiles(workspace.currentWorkspace));

/** New files of a folder get their name when they are saved */
function renameOpenFile() {
  const file = fs.value.getActiveFile();
  if (!file) return;
  if (file.path) askToMove(workspace.currentWorkspace, file.path);
  else if (workspace.currentWorkspace.folder) void saveFile(workspace.currentWorkspace, file.id);
  else fs.value.startRename(file.id);
}

/** The trash button: a file on disk is asked about first */
function deleteOpenFile() {
  const file = fs.value.getActiveFile();
  if (file?.path) deleteRequest.value = { workspace: workspace.currentWorkspace, path: file.path };
  else if (file) fs.value.deleteFile(file.id);
}

const { newFile, newPipeline, newLabExample, newLabFile, selectedSiemInfo, selectedSiemName, pipelineExamples } = useNewFile();
const atomicOpen = ref(false);

const groupedFiles = computed(function () {
  const config = fs.value.files.filter((f) => f.type === "pipeline");
  const filters = fs.value.files.filter((f) => f.type === "filter");
  const rules = fs.value.files.filter((f) => ["sigma", "correlation"].includes(f.type));

  const tests = fs.value.files.filter((f) => f.type === "test");
  const vms = fs.value.files.filter((f) => f.type === "vm");

  return {
    config,
    filters,
    rules,
    tests,
    vms,
  };
});
</script>

<template>
  <div class="flex flex-col h-full">
    <div class="space-y-2">
      <div class="flex bg-background pt-1 pl-2.5 pb-0 mb-0.5">
        <TooltipProvider>
          <DropdownMenu>
            <DropdownMenuTrigger>
              <Tooltip>
                <TooltipTrigger>
                  <Button class="h-6 w-6" data-test-id="new-sigma-rule" size="icon">
                    <Plus class="h-4 w-4" />
                  </Button>
                </TooltipTrigger>
                <TooltipContent align="start" side="bottom">
                  <p>Add to library</p>
                </TooltipContent>
              </Tooltip>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="start" side="bottom">
              <DropdownMenuGroup>
                <DropdownMenuLabel>Rule Type</DropdownMenuLabel>
              </DropdownMenuGroup>
              <DropdownMenuSub>
                <DropdownMenuSubTrigger class="flex gap-2 items-center">
                  <SigmaLogo class="h-4 w-4" />
                  <span>Sigma Rule</span>
                </DropdownMenuSubTrigger>
                <DropdownMenuPortal>
                  <DropdownMenuSubContent>
                    <DropdownMenuItem class="flex flex-col items-start gap-1" @click="newFile('sigma', 'process_creation')">
                      Process Creation
                      <p class="text-muted-foreground">Detect process execution events</p>
                    </DropdownMenuItem>
                    <DropdownMenuItem class="flex flex-col items-start gap-1" @click="newFile('sigma', 'network_connection')">
                      Network Connection
                      <p class="text-muted-foreground">Detect outbound network activity</p>
                    </DropdownMenuItem>
                    <DropdownMenuItem class="flex flex-col items-start gap-1" @click="newFile('sigma', 'registry_event')">
                      Registry Event
                      <p class="text-muted-foreground">Detect registry key modifications</p>
                    </DropdownMenuItem>
                    <DropdownMenuItem class="flex flex-col items-start gap-1" @click="newFile('sigma', 'file_event')">
                      File Event
                      <p class="text-muted-foreground">Detect file creation or changes</p>
                    </DropdownMenuItem>
                  </DropdownMenuSubContent>
                </DropdownMenuPortal>
              </DropdownMenuSub>
              <DropdownMenuSub>
                <DropdownMenuSubTrigger class="flex gap-2 items-center">
                  <SigmaLogo class="h-4 w-4" />
                  <span>Sigma Correlation Rule</span>
                </DropdownMenuSubTrigger>
                <DropdownMenuPortal>
                  <DropdownMenuSubContent>
                    <DropdownMenuItem class="flex flex-col items-start gap-1" @click="newFile('correlation', 'eventCount')">
                      Event Count
                      <p class="text-muted-foreground">Count the number of events in a time window</p>
                    </DropdownMenuItem>
                    <DropdownMenuItem class="flex flex-col items-start gap-1" @click="newFile('correlation', 'valueCount')">
                      Value Count
                      <p class="text-muted-foreground">Count the number of individual values in a time window</p>
                    </DropdownMenuItem>
                    <DropdownMenuItem class="flex flex-col items-start gap-1" @click="newFile('correlation', 'temporal')">
                      Temporal
                      <p class="text-muted-foreground">Multiple different events close together in time</p>
                    </DropdownMenuItem>
                    <DropdownMenuItem disabled>Ordered Temporal</DropdownMenuItem>
                  </DropdownMenuSubContent>
                </DropdownMenuPortal>
              </DropdownMenuSub>
              <DropdownMenuSeparator />
              <DropdownMenuItem class="flex gap-2 items-center" @click="newFile('filter')">
                <Filter class="h-4 w-4" />
                <span>Sigma Filter</span>
              </DropdownMenuItem>
              <DropdownMenuSub>
                <DropdownMenuSubTrigger class="flex gap-2 items-center" data-test-id="new-pipeline">
                  <Workflow class="h-4 w-4" />
                  <span>Sigma Pipeline</span>
                </DropdownMenuSubTrigger>
                <DropdownMenuPortal>
                  <DropdownMenuSubContent
                    class="w-72 max-w-[calc(100vw-1rem)] max-h-[min(32rem,var(--reka-dropdown-menu-content-available-height))] overflow-y-auto"
                    data-test-id="pipeline-examples"
                  >
                    <template v-if="pipelineExamples.specific.length">
                      <DropdownMenuLabel class="flex items-center gap-1.5 text-xs text-muted-foreground">
                        <component
                          :is="selectedSiemInfo.icon as any"
                          v-if="selectedSiemInfo?.icon"
                          aria-hidden="true"
                          class="h-3.5 w-3.5"
                          :class="selectedSiemInfo.colorClass"
                        />
                        For {{ selectedSiemName }}
                      </DropdownMenuLabel>
                      <DropdownMenuItem
                        v-for="example in pipelineExamples.specific"
                        :key="example.id"
                        :data-example="example.id"
                        class="flex items-start gap-2.5"
                        @click="newPipeline(example.id)"
                      >
                        <component :is="pipelineExampleIcon(example.id)" class="mt-0.5 h-4 w-4 shrink-0" />
                        <div class="flex flex-col gap-1">
                          {{ example.title }}
                          <p class="text-muted-foreground">{{ example.description }}</p>
                        </div>
                      </DropdownMenuItem>
                      <DropdownMenuSeparator />
                    </template>
                    <DropdownMenuLabel class="text-xs text-muted-foreground">Any SIEM</DropdownMenuLabel>
                    <DropdownMenuItem
                      v-for="example in pipelineExamples.generic"
                      :key="example.id"
                      :data-example="example.id"
                      class="flex items-start gap-2.5"
                      @click="newPipeline(example.id)"
                    >
                      <component :is="pipelineExampleIcon(example.id)" class="mt-0.5 h-4 w-4 shrink-0" />
                      <div class="flex flex-col gap-1">
                        {{ example.title }}
                        <p class="text-muted-foreground">{{ example.description }}</p>
                      </div>
                    </DropdownMenuItem>
                  </DropdownMenuSubContent>
                </DropdownMenuPortal>
              </DropdownMenuSub>
              <DropdownMenuSeparator />
              <DropdownMenuSub>
                <DropdownMenuSubTrigger class="flex gap-2 items-center" data-test-id="new-lab-test">
                  <FlaskConical class="h-4 w-4" />
                  <span>Lab Test</span>
                </DropdownMenuSubTrigger>
                <DropdownMenuPortal>
                  <DropdownMenuSubContent class="w-72 max-w-[calc(100vw-1rem)]">
                    <DropdownMenuItem class="flex flex-col items-start gap-1" @click="newLabFile('test', 'new_test', TEST_TEMPLATE)">
                      Blank test
                      <p class="text-muted-foreground">Commands to run in a Linux VM, graded by this workspace's rules</p>
                    </DropdownMenuItem>
                    <DropdownMenuItem class="flex flex-col items-start gap-1" data-test-id="new-lab-atomic" @click="atomicOpen = true">
                      Atomic Red Team technique
                      <p class="text-muted-foreground">Import a technique's Linux tests by ID</p>
                    </DropdownMenuItem>
                    <DropdownMenuSeparator />
                    <DropdownMenuLabel class="text-xs text-muted-foreground">Examples, each with its rule</DropdownMenuLabel>
                    <DropdownMenuItem
                      v-for="example in LAB_EXAMPLES"
                      :key="example.id"
                      :data-example="example.id"
                      class="flex items-baseline justify-between gap-3"
                      @click="newLabExample(example.id)"
                    >
                      <span class="truncate">{{ example.title }}</span>
                      <span class="shrink-0 text-xs text-muted-foreground tabular-nums">{{ example.attack }}</span>
                    </DropdownMenuItem>
                  </DropdownMenuSubContent>
                </DropdownMenuPortal>
              </DropdownMenuSub>
              <DropdownMenuItem class="flex gap-2 items-center" @click="newLabFile('vm', 'linux_vm', VM_TEMPLATE)">
                <Server class="h-4 w-4" />
                <span>Lab VM</span>
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>

          <Tooltip v-if="workspace.currentWorkspace?.folder">
            <TooltipTrigger>
              <Button
                class="h-6 w-6"
                size="icon"
                variant="ghost"
                aria-label="Save the file"
                :disabled="!unsaved.some((f) => f.id === fs.currentlyOpenFileId)"
                @click="fs.currentlyOpenFileId && saveFile(workspace.currentWorkspace, fs.currentlyOpenFileId)"
              >
                <Save class="text-muted-foreground h-4 w-4" />
              </Button>
            </TooltipTrigger>
            <TooltipContent align="start" side="bottom">
              <p>Save the file</p>
            </TooltipContent>
          </Tooltip>
          <Tooltip>
            <TooltipTrigger>
              <Button class="h-6 w-6" size="icon" variant="ghost" @click="renameOpenFile">
                <TextCursor class="text-muted-foreground h-4 w-4" />
              </Button>
            </TooltipTrigger>
            <TooltipContent align="start" side="bottom">
              <p>Rename File</p>
            </TooltipContent>
          </Tooltip>

          <Tooltip>
            <TooltipTrigger>
              <Button class="h-6 w-6" size="icon" variant="ghost" @click="fs.currentlyOpenFileId && fs.duplicateFile(fs.currentlyOpenFileId)">
                <Files class="text-muted-foreground h-4 w-4" />
              </Button>
            </TooltipTrigger>
            <TooltipContent align="start" side="bottom">
              <p>Duplicate</p>
            </TooltipContent>
          </Tooltip>

          <Tooltip>
            <TooltipTrigger>
              <Button class="h-6 w-6" size="icon" variant="ghost" @click="deleteOpenFile">
                <Trash class="text-muted-foreground h-4 w-4" />
              </Button>
            </TooltipTrigger>
            <TooltipContent align="start" side="bottom">
              <p>Delete File(s)</p>
            </TooltipContent>
          </Tooltip>
        </TooltipProvider>
      </div>
      <div v-if="!workspace.currentWorkspace?.folder" class="min-h-0">
        <ScrollArea class="h-full">
          <div class="space-y-1 p-2">
            <template v-for="(files, type) in groupedFiles" :key="type">
              <template v-if="files.length">
                <div>
                  <Button class="w-full justify-start h-7 px-2 hover:bg-muted/50" variant="ghost">
                    <Folder class="mr-2 text-muted-foreground h-4 w-4" />
                    <span class="truncate">{{ type }}</span>
                  </Button>
                </div>
                <FileListItem v-for="file in files" :key="file.id" :file="file" />
              </template>
            </template>
          </div>
        </ScrollArea>
      </div>
    </div>
    <FolderTree v-if="workspace.currentWorkspace?.folder" :key="workspace.currentWorkspace.id" class="flex-1 pt-1.5" @convert="(dir) => emit('convert', dir)" />
    <LabAtomicDialog v-model:open="atomicOpen" @imported="(file) => newLabFile('test', file.name, file.content)" />
  </div>
</template>

<style scoped>
.group:hover .hover-actions {
  opacity: 1;
}

.hover-actions {
  opacity: 0;
  transition: opacity 0.2s;
}
</style>
