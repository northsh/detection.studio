<script lang="ts" setup>
import type { FileItem } from "@/types/types";
import { FileText } from "lucide-vue-next";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { ContextMenu, ContextMenuContent, ContextMenuItem, ContextMenuSeparator, ContextMenuTrigger } from "@/components/ui/context-menu";
import { computed, useTemplateRef, watchEffect } from "vue";
import { useDebounceFn, useFocus } from "@vueuse/core";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { showHistory } from "@/composables/useFileHistory";
import { useWorkspaceStore } from "@/stores/WorkspaceStore";

const workspace = useWorkspaceStore();
const fs = computed(() => workspace.currentWorkspace?.fileStore());
const sigma = computed(() => workspace.currentWorkspace?.sigmaStore());

const props = defineProps<{
  file: FileItem;
}>();

/** A filter or pipeline can stay in the workspace without changing the query */
function toggle() {
  const file = fs.value.files.find((f) => f.id === props.file.id);
  if (file) file.off = !file.off;
}

function openHistory() {
  fs.value.openFile(props.file.id);
  showHistory(true);
}

const inputRef = useTemplateRef("rename-input");
const { focused } = useFocus(computed(() => inputRef?.value?.$el));

watchEffect(
  () => {
    focused.value = !!inputRef.value;
    if (focused.value) {
      inputRef.value?.$el.select();
    }
  },
  {
    flush: "post",
  },
);

/**
 * Lose focus on blur
 */
const debounceFocus = useDebounceFn(() => {
  if (!focused.value) {
    fs.value.saveRename();
  }
}, 100);
</script>

<template>
  <ContextMenu>
    <ContextMenuTrigger>
      <div class="group relative">
        <Button
          :class="[
            'w-full justify-start h-6 pointer-coarse:h-10 pointer-coarse:text-sm rounded-sm px-2 text-xs hover:bg-muted/50 flex gap-1.5 outline-primary/30',
            fs.currentlyOpenFileId == file.id && 'bg-muted outline-1',
          ]"
          variant="ghost"
          @click="fs.openFile(file.id)"
        >
          <FileText class="ml-3 size-3.5 shrink-0 text-muted-foreground" />
          <span v-if="fs.fileBeingEdited === file.id" @click.stop>
            <Input
              ref="rename-input"
              v-model="fs.editingFileName"
              class="bg-transparent border-none outline-hidden focus:ring-1 focus:ring-primary px-1 -ml-1 h-6 text-xs"
              @blur="debounceFocus"
              @keyup.enter="fs.saveRename"
              @keyup.esc="fs.cancelRename"
            />
          </span>
          <span v-else class="truncate" :class="file.off && 'text-muted-foreground'" @dblclick="fs.startRename(file.id)">
            {{ file.name }}<span class="pl-0.5 text-muted-foreground/70 truncate">.yml</span>
          </span>
          <div class="grow"></div>
          <span v-if="file.off" class="text-xs text-muted-foreground">off</span>

          <Tooltip>
            <TooltipTrigger>
              <span v-if="sigma.active_sigma_rule_file_id === file.id" class="block size-1.5 bg-[oklch(var(--pane-l)_var(--pane-c)_285)]"></span>
            </TooltipTrigger>
            <TooltipContent align="start" side="bottom">
              <p>Active Sigma Rule</p>
            </TooltipContent>
          </Tooltip>
        </Button>
      </div>
    </ContextMenuTrigger>
    <ContextMenuContent>
      <ContextMenuItem @click="fs.openFile(file.id)">Open</ContextMenuItem>
      <ContextMenuSeparator />
      <ContextMenuItem disabled>Create Filter</ContextMenuItem>
      <ContextMenuItem disabled>Create Field Mapping Pipeline</ContextMenuItem>
      <ContextMenuItem disabled>Create Logsource Pipeline</ContextMenuItem>
      <ContextMenuSeparator />
      <ContextMenuItem v-if="file.type === 'filter' || file.type === 'pipeline'" @click="toggle">{{ file.off ? "Turn on" : "Turn off" }}</ContextMenuItem>
      <ContextMenuItem @click="fs.duplicateFile(file.id)">Duplicate</ContextMenuItem>
      <ContextMenuItem @click="fs.startRename(file.id)">Rename</ContextMenuItem>
      <ContextMenuItem @click="openHistory">History</ContextMenuItem>
      <ContextMenuItem class="text-red-600" @click="fs.deleteFile(file.id)">Delete</ContextMenuItem>
    </ContextMenuContent>
  </ContextMenu>
</template>
