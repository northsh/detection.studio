<script lang="ts" setup>
import { Button } from "@/components/ui/button";
import { Files, Folder, Save, TextCursor, Trash } from "lucide-vue-next";
import { computed } from "vue";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@/components/ui/tooltip";
import FileListItem from "./FileListItem.vue";
import NewFileMenu from "./NewFileMenu.vue";
import FolderTree from "./FolderTree.vue";
import { askToMove, deleteRequest, saveFile, unsavedFiles } from "@/lib/folder/session";
import { useWorkspaceStore } from "@/stores/WorkspaceStore";
import { PhFiles } from "@phosphor-icons/vue";
import Pane from "@/components/workbench/Pane.vue";

/**
 * Editing Focus
 */

const workspace = useWorkspaceStore();
const fs = computed(() => workspace.currentWorkspace?.fileStore());
const emit = defineEmits<{ convert: [dir: string]; close: [] }>();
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
  <Pane id="files" class="@container" title="Files" :icon="PhFiles" closable @close="emit('close')">
    <template #actions>
      <TooltipProvider>
        <NewFileMenu />

        <Tooltip v-if="workspace.currentWorkspace?.folder">
          <TooltipTrigger>
            <Button
              class="size-5.5 rounded-sm"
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
          <TooltipTrigger class="@max-[13rem]:hidden">
            <Button class="size-5.5 rounded-sm" size="icon" variant="ghost" @click="renameOpenFile">
              <TextCursor class="text-muted-foreground h-4 w-4" />
            </Button>
          </TooltipTrigger>
          <TooltipContent align="start" side="bottom">
            <p>Rename File</p>
          </TooltipContent>
        </Tooltip>

        <Tooltip>
          <TooltipTrigger class="@max-[13rem]:hidden">
            <Button class="size-5.5 rounded-sm" size="icon" variant="ghost" @click="fs.currentlyOpenFileId && fs.duplicateFile(fs.currentlyOpenFileId)">
              <Files class="text-muted-foreground h-4 w-4" />
            </Button>
          </TooltipTrigger>
          <TooltipContent align="start" side="bottom">
            <p>Duplicate</p>
          </TooltipContent>
        </Tooltip>

        <Tooltip>
          <TooltipTrigger class="@max-[13rem]:hidden">
            <Button class="size-5.5 rounded-sm" size="icon" variant="ghost" @click="deleteOpenFile">
              <Trash class="text-muted-foreground h-4 w-4" />
            </Button>
          </TooltipTrigger>
          <TooltipContent align="start" side="bottom">
            <p>Delete File(s)</p>
          </TooltipContent>
        </Tooltip>
      </TooltipProvider>
    </template>
    <div v-if="!workspace.currentWorkspace?.folder" class="min-h-0 flex-1">
      <ScrollArea class="h-full">
        <div class="p-1">
          <template v-for="(files, type) in groupedFiles" :key="type">
            <template v-if="files.length">
              <div>
                <p class="flex h-6 w-full items-center px-2 text-xs text-muted-foreground">
                  <Folder class="mr-1.5 size-3.5" />
                  <span class="truncate">{{ type }}</span>
                </p>
              </div>
              <FileListItem v-for="file in files" :key="file.id" :file="file" />
            </template>
          </template>
        </div>
      </ScrollArea>
    </div>
    <FolderTree v-if="workspace.currentWorkspace?.folder" :key="workspace.currentWorkspace.id" class="flex-1 pt-1.5" @convert="(dir) => emit('convert', dir)" />
  </Pane>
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
