<script setup lang="ts">
/** The files deleted from the open workspace, each with a way back */
import { ref, watch } from "vue";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { bringBack, fileHistory } from "@/composables/useFileHistory";
import { folderOf } from "@/lib/folder/session";
import { deletedFiles, historyRevision } from "@/lib/history/history";
import { KEEP_DAYS, type Version } from "@/lib/history/versions";
import { useWorkspaceStore } from "@/stores/WorkspaceStore";

const store = useWorkspaceStore();
const files = ref<Version[] | null>(null);
watch(
  [() => fileHistory.deleted, historyRevision],
  async ([open]) => {
    if (!open) return;
    const workspace = store.currentWorkspace;
    // A path can be in use again, from a git checkout for one
    const there = folderOf(workspace)?.entries;
    files.value = (await deletedFiles(workspace.id).catch(() => [])).filter((v) => !there?.has(v.file));
  },
  { immediate: true },
);
async function restore(version: Version) {
  await bringBack(store.currentWorkspace, version);
  fileHistory.deleted = false;
}
const when = (at: number) => new Date(at).toLocaleString("en", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", hour12: false });
</script>

<template>
  <Dialog v-model:open="fileHistory.deleted">
    <DialogContent class="sm:max-w-lg" data-test-id="deleted-files" :data-sentry-mask="store.currentWorkspace.folder ? '' : undefined">
      <DialogHeader>
        <DialogTitle>Deleted files</DialogTitle>
        <DialogDescription>
          Files deleted from {{ store.currentWorkspace.name }} in the last {{ KEEP_DAYS }} days. They are kept in this browser.
          <template v-if="store.currentWorkspace.folder">Save a restored file to write it to the folder.</template>
        </DialogDescription>
      </DialogHeader>
      <p v-if="files && !files.length" class="text-sm text-muted-foreground">Nothing was deleted here.</p>
      <ul v-else class="-mx-2 max-h-80 overflow-y-auto text-sm">
        <li v-for="v in files" :key="v.id" class="flex items-center gap-3 rounded-sm px-2 py-1.5 hover:bg-muted/60">
          <span class="min-w-0 flex-1">
            <span class="block truncate font-medium">{{ v.name }}</span>
            <span class="block truncate text-xs text-muted-foreground">{{ v.file.includes("/") ? `${v.file}, ` : "" }}deleted {{ when(v.at) }}</span>
          </span>
          <Button size="sm" variant="outline" @click="restore(v)">Restore</Button>
        </li>
      </ul>
    </DialogContent>
  </Dialog>
</template>
