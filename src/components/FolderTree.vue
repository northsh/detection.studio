<script lang="ts" setup>
/**
 * The files of a folder workspace. The rows are virtual, because a rule
 * repository holds thousands of them.
 */
import { computed, nextTick, ref, watch } from "vue";
import { useMediaQuery } from "@vueuse/core";
import { useVirtualizer } from "@tanstack/vue-virtual";
import { ChevronDown, ChevronRight, FileText, Filter, FlaskConical, RefreshCw, Server, Workflow } from "lucide-vue-next";
import { Button } from "@/components/ui/button";
import { ContextMenu, ContextMenuContent, ContextMenuItem, ContextMenuSeparator, ContextMenuTrigger } from "@/components/ui/context-menu";
import { useWorkspaceStore } from "@/stores/WorkspaceStore";
import { isConflict, isUnsaved, treeRows, type TreeRow } from "@/lib/folder/files";
import { showHistory } from "@/composables/useFileHistory";
import { askToMove, chooseFolderAgain, connectFolder, deleteRequest, folderOf, openEntry, refreshFolder, revertFile, saveFile } from "@/lib/folder/session";
import { canOpenFolders, MAX_FILES } from "@/lib/folder/disk";
import type { FileItem, FileType } from "@/types/types";

const emit = defineEmits<{ convert: [dir: string] }>();

const store = useWorkspaceStore();
const workspace = computed(() => store.currentWorkspace);
const session = computed(() => folderOf(workspace.value));
const fs = computed(() => workspace.value.fileStore());

const query = ref("");
/** New files stay at the top until they have a place in the folder */
const fresh = computed(() => fs.value.files.filter((f) => !f.path));
const loaded = computed(() => new Map(fs.value.files.filter((f) => f.path).map((f) => [f.path!, f])));
const active = computed(() => fs.value.getActiveFile());
const rows = computed(() => (session.value ? treeRows(session.value.entries.values(), session.value.open, query.value) : []));

// A finger needs taller rows than a pointer
const touch = useMediaQuery("(pointer: coarse)");
const rowHeight = computed(() => (touch.value ? 40 : 26));
const scroller = ref<HTMLElement | null>(null);
const virtual = useVirtualizer(
  computed(() => ({
    count: rows.value.length,
    getScrollElement: () => scroller.value,
    estimateSize: () => rowHeight.value,
    overscan: 12,
    getItemKey: (i) => rows.value[i].path,
  })),
);

watch(rowHeight, () => virtual.value.measure());

const ICONS: Record<FileType, unknown> = { sigma: FileText, correlation: FileText, filter: Filter, pipeline: Workflow, test: FlaskConical, vm: Server };

const inFolder = (row: TreeRow) => (row.kind === "file" ? loaded.value.get(row.path) : undefined);
const isOff = (row: TreeRow) => !!inFolder(row)?.off;

function click(row: TreeRow) {
  if (row.kind === "file") openEntry(workspace.value, row.path);
  else if (!query.value.trim()) toggleDir(row.path);
}
function toggleDir(path: string) {
  const open = session.value!.open;
  if (!open.delete(path)) open.add(path);
}

/** The row, or the new file, that was right-clicked */
const target = ref<{ row?: TreeRow; file?: FileItem }>({});
const canApply = computed(() => target.value.file?.type === "filter" || target.value.file?.type === "pipeline");

// The open file's row comes into view when another file is opened
watch(
  () => active.value?.path,
  async (path) => {
    if (!path) return;
    await nextTick();
    const at = rows.value.findIndex((r) => r.path === path);
    if (at >= 0) virtual.value.scrollToIndex(at, { align: "auto" });
  },
);

function openHistory(path: string) {
  openEntry(workspace.value, path);
  showHistory(true);
}
</script>

<template>
  <div class="flex h-full min-h-0 flex-col text-sm" data-test-id="folder-tree">
    <div class="flex items-center gap-1 px-2 pb-1">
      <input
        v-model="query"
        type="search"
        placeholder="Filter by path or title"
        aria-label="Filter files"
        class="h-7 min-w-0 flex-1 rounded-md border bg-transparent px-2 text-base outline-none placeholder:text-muted-foreground focus:border-ring sm:text-xs"
      />
      <Button class="size-7 shrink-0" size="icon" variant="ghost" aria-label="Read the folder again" @click="refreshFolder(workspace)">
        <RefreshCw class="size-3.5 text-muted-foreground" />
      </Button>
    </div>

    <div v-if="session?.status === 'locked' || session?.status === 'missing'" class="space-y-2 px-3 py-2 text-xs" data-test-id="folder-reconnect">
      <p v-if="session.status === 'locked'" class="text-muted-foreground">The browser asks again before it opens {{ workspace.folder }} after a reload.</p>
      <p v-else class="text-muted-foreground">{{ workspace.folder }} was moved, or the browser forgot where it is. Unsaved edits are still here.</p>
      <Button v-if="session.status === 'locked'" size="sm" class="h-7 text-xs" @click="connectFolder(workspace, true)">Reconnect the folder</Button>
      <Button v-else-if="canOpenFolders()" size="sm" class="h-7 text-xs" @click="chooseFolderAgain(workspace)">Choose the folder</Button>
    </div>
    <p v-else-if="session?.status === 'ready' && !rows.length" class="px-3 py-2 text-xs text-muted-foreground">
      {{ query.trim() ? "No file has these words in its path or title." : "No Sigma rules, filters or pipelines in this folder yet." }}
    </p>
    <p v-else-if="!session || session.status === 'reading'" class="px-3 py-2 text-xs text-muted-foreground">Reading the folder…</p>

    <ContextMenu>
      <ContextMenuTrigger as-child>
        <div ref="scroller" class="min-h-0 flex-1 overflow-y-auto px-1 pb-2" @contextmenu.self.prevent.stop>
          <button
            v-for="f in fresh"
            :key="f.id"
            type="button"
            class="flex h-[26px] pointer-coarse:h-10 w-full items-center gap-1.5 rounded px-2 text-left hover:bg-muted/50"
            :class="active?.id === f.id && 'bg-muted'"
            @click="fs.openFile(f.id)"
            @contextmenu="target = { file: f }"
          >
            <component :is="ICONS[f.type]" class="size-3.5 shrink-0 text-muted-foreground" />
            <span class="truncate">{{ f.name }}</span>
            <span class="ml-auto shrink-0 text-xs text-muted-foreground">not saved yet</span>
          </button>

          <div class="relative w-full" :style="{ height: `${virtual.getTotalSize()}px` }">
            <template v-for="v in virtual.getVirtualItems()" :key="String(v.key)">
              <button
                v-if="rows[v.index]"
                type="button"
                class="absolute inset-x-0 top-0 flex h-[26px] pointer-coarse:h-10 items-center gap-1.5 rounded pr-2 text-left hover:bg-muted/50"
                :class="active?.path === rows[v.index].path && 'bg-muted'"
                :style="{ transform: `translateY(${v.start}px)`, paddingLeft: `${8 + rows[v.index].depth * 12}px` }"
                :aria-expanded="rows[v.index].kind === 'dir' ? (rows[v.index] as { open: boolean }).open : undefined"
                :data-path="rows[v.index].path"
                @click="click(rows[v.index])"
                @contextmenu="target = { row: rows[v.index], file: inFolder(rows[v.index]) }"
              >
                <template v-for="row in [rows[v.index]]" :key="row.path">
                  <template v-if="row.kind === 'dir'">
                    <component :is="row.open ? ChevronDown : ChevronRight" class="size-3.5 shrink-0 text-muted-foreground" />
                    <span class="truncate">{{ row.name }}</span>
                    <span class="ml-auto shrink-0 text-xs tabular-nums text-muted-foreground">{{ row.count }}</span>
                  </template>
                  <template v-else>
                    <component :is="ICONS[row.type]" class="size-3.5 shrink-0 text-muted-foreground" />
                    <span class="truncate" :class="isOff(row) && 'text-muted-foreground'">{{ row.name }}</span>
                    <span v-if="inFolder(row) && isConflict(inFolder(row)!, session!.entries)" class="ml-auto shrink-0 text-xs text-red-700 dark:text-red-400"
                      >changed on disk</span
                    >
                    <span v-else-if="inFolder(row) && isUnsaved(inFolder(row)!)" class="ml-auto size-2 shrink-0 rounded-full bg-foreground/60"
                      ><span class="sr-only">Unsaved edits</span></span
                    >
                    <span v-else-if="isOff(row)" class="ml-auto shrink-0 text-xs text-muted-foreground">off</span>
                    <span
                      v-if="workspace.sigmaStore().active_sigma_rule_file_id === inFolder(row)?.id && inFolder(row)"
                      class="size-2 shrink-0 rounded-full bg-sky-500"
                      :class="!isUnsaved(inFolder(row)!) && 'ml-auto'"
                      ><span class="sr-only">Active Sigma rule</span></span
                    >
                  </template>
                </template>
              </button>
            </template>
          </div>
        </div>
      </ContextMenuTrigger>
      <ContextMenuContent>
        <template v-if="target.row?.kind === 'dir'">
          <ContextMenuItem @click="emit('convert', target.row.path)">Convert the rules in this folder…</ContextMenuItem>
        </template>
        <template v-else>
          <ContextMenuItem @click="target.row ? click(target.row) : target.file && fs.openFile(target.file.id)">Open</ContextMenuItem>
          <ContextMenuItem v-if="canApply" @click="target.file!.off = !target.file!.off">{{ target.file!.off ? "Turn on" : "Turn off" }}</ContextMenuItem>
          <ContextMenuSeparator />
          <ContextMenuItem :disabled="!target.file || !isUnsaved(target.file)" @click="saveFile(workspace, target.file!.id)">Save</ContextMenuItem>
          <ContextMenuItem v-if="target.row" :disabled="!target.file || !isUnsaved(target.file)" @click="revertFile(workspace, target.file!.id)"
            >Undo unsaved edits</ContextMenuItem
          >
          <template v-if="target.row">
            <ContextMenuItem @click="askToMove(workspace, target.row!.path)">Rename or move…</ContextMenuItem>
            <ContextMenuItem @click="openHistory(target.row!.path)">History</ContextMenuItem>
            <ContextMenuItem class="text-red-600" @click="deleteRequest = { workspace, path: target.row!.path }">Delete…</ContextMenuItem>
          </template>
          <ContextMenuItem v-else class="text-red-600" @click="target.file && fs.deleteFile(target.file.id)">Discard</ContextMenuItem>
        </template>
      </ContextMenuContent>
    </ContextMenu>

    <p v-if="session?.truncated || session?.unreadable.length" class="border-t px-3 py-1.5 text-xs text-muted-foreground">
      <template v-if="session.truncated">Only the first {{ MAX_FILES.toLocaleString("en") }} YAML files are listed. </template>
      <template v-if="session.unreadable.length">
        {{ session.unreadable.length }} not listed, because they are over 1 MB or not UTF-8: {{ session.unreadable.slice(0, 3).join(", ") }}
      </template>
    </p>
  </div>
</template>
