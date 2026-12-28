<script lang="ts" setup>
import { labFiles } from "@/composables/useStudioLab";
import { computed } from "vue";
import { ChevronDown, Download, FileArchive, ListChecks } from "lucide-vue-next";
import { Button } from "@/components/ui/button";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import { useWorkspaceStore } from "@/stores/WorkspaceStore.ts";
import { exportWorkspace } from "@/lib/exportWorkspace";

const emit = defineEmits<{ convertAll: [] }>();

const workspace = useWorkspaceStore();
const fs = computed(() => workspace.currentWorkspace?.fileStore());
const sigma = computed(() => workspace.currentWorkspace?.sigmaStore());

const hasRules = computed(() => fs.value?.files.some((f) => f.type === "sigma" || f.type === "correlation") ?? false);

function exportFiles() {
  if (fs.value) exportWorkspace(fs.value.files, sigma.value?.selected_siem, labFiles(fs.value.files));
}

defineExpose({ exportFiles });
</script>

<template>
  <DropdownMenu>
    <DropdownMenuTrigger as-child>
      <Button
        :disabled="!fs?.files.length && !workspace.currentWorkspace?.folder"
        class="flex h-8 gap-2"
        size="sm"
        variant="secondary"
        data-test-id="export-menu"
      >
        <Download class="h-3.5 w-3.5" />
        Export
        <ChevronDown class="h-3.5 w-3.5 opacity-60" />
      </Button>
    </DropdownMenuTrigger>
    <DropdownMenuContent align="end" class="w-64">
      <DropdownMenuItem class="flex items-start gap-2" :disabled="!!workspace.currentWorkspace?.folder" @click="exportFiles">
        <FileArchive class="mt-0.5 h-4 w-4" />
        <div class="flex flex-col">
          <span>Workspace files</span>
          <span class="text-xs text-muted-foreground">{{
            workspace.currentWorkspace?.folder ? "These files are already on this computer" : "Rules, pipelines and filters as a ZIP for sigma-cli"
          }}</span>
        </div>
      </DropdownMenuItem>
      <DropdownMenuItem
        class="flex items-start gap-2"
        :disabled="!hasRules && !workspace.currentWorkspace?.folder"
        data-test-id="convert-all"
        @click="emit('convertAll')"
      >
        <ListChecks class="mt-0.5 h-4 w-4" />
        <div class="flex flex-col">
          <span>Convert all rules…</span>
          <span class="text-xs text-muted-foreground">Every rule as queries for the selected SIEM</span>
        </div>
      </DropdownMenuItem>
    </DropdownMenuContent>
  </DropdownMenu>
</template>
