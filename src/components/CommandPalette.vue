<script setup lang="ts">
/** ⌘K: every command of the page, the workspace's files, other workspaces and handbook pages. ⌘P shows files alone. */
import { computed, nextTick, onMounted, ref, watch } from "vue";
import { useRouter } from "vue-router";
import { BookOpen, FileText, Layers2, Search, SquareTerminal } from "lucide-vue-next";
import { Dialog, DialogContent, DialogTitle } from "@/components/ui/dialog";
import { PAGES } from "@/docs/nav";
import { allCommands, isMac, palette, rank, shortcutKeys } from "@/lib/commands";
import { dirName, stem, titleOf } from "@/lib/folder/files";
import { folderOf, openEntry } from "@/lib/folder/session";
import { revealLine } from "@/lib/reveal";
import { useWorkspaceStore } from "@/stores/WorkspaceStore";

interface Item {
  key: string;
  group: string;
  title: string;
  detail?: string;
  search?: string;
  icon: unknown;
  keys?: string[];
  disabled?: string;
  run: () => unknown;
}

const router = useRouter();
const store = useWorkspaceStore();
const query = ref("");
const selected = ref(0);
const input = ref<HTMLInputElement | null>(null);
const list = ref<HTMLElement | null>(null);

const commands = computed<Item[]>(() =>
  allCommands()
    .filter((c) => !c.hidden)
    .map((c) => ({
      key: c.id,
      group: c.group,
      title: c.title,
      search: `${c.group} ${c.keywords ?? ""}`,
      icon: c.icon ?? SquareTerminal,
      keys: c.shortcut ? shortcutKeys(c.shortcut, isMac()) : undefined,
      disabled: c.disabled?.(),
      run: c.run,
    })),
);

/** Opens a file wherever the palette was called from */
function show(open: () => unknown) {
  if (router.currentRoute.value.path !== "/") router.push("/");
  open();
}

const files = computed<Item[]>(() => {
  const workspace = store.currentWorkspace;
  const fs = workspace.fileStore();
  const own = fs.files.map((f) => ({ path: f.path, id: f.id, name: f.name, title: titleOf(f.content) }));
  const session = folderOf(workspace);
  const have = new Set(own.map((f) => f.path));
  const rest = session
    ? [...session.entries.values()].filter((e) => e.type && !have.has(e.path)).map((e) => ({ path: e.path, id: "", name: stem(e.path), title: e.title }))
    : [];
  return [...own, ...rest].map((f) => ({
    key: `file:${f.id || f.path}`,
    group: "Files",
    title: f.name,
    detail: [f.title, f.path && dirName(f.path)].filter(Boolean).join(", "),
    search: `${f.title ?? ""} ${f.path ?? ""}`,
    icon: FileText,
    run: () => show(() => (f.id ? fs.openFile(f.id) : openEntry(workspace, f.path!))),
  }));
});

const workspaces = computed<Item[]>(() =>
  store.availableWorkspaces
    .filter((w) => w.id !== store.currentWorkspace.id)
    .map((w) => ({
      key: `workspace:${w.id}`,
      group: "Workspaces",
      title: w.name,
      search: "switch workspace",
      icon: Layers2,
      run: () => show(() => store.setCurrentWorkspace(w)),
    })),
);

const pages: Item[] = PAGES.map((p) => ({
  key: `page:${p.url}`,
  group: "Detection Handbook",
  title: p.frontmatter.title,
  detail: p.group,
  search: `${p.frontmatter.description ?? ""} ${p.group ?? ""}`,
  icon: BookOpen,
  run: () => router.push(p.url),
}));

const text = (i: Item): [string, string | undefined] => [i.title, i.search];

/** Sections in the order they are shown, commands in the order they were registered */
const sections = computed<{ name: string; items: Item[] }[]>(() => {
  const q = query.value.replace(/^>/, "");
  const byGroup = (items: Item[]) => {
    const groups = new Map<string, Item[]>();
    for (const i of items) groups.set(i.group, [...(groups.get(i.group) ?? []), i]);
    return [...groups].map(([name, items]) => ({ name, items }));
  };
  if (palette.value === "line") {
    const file = store.currentWorkspace.fileStore().getActiveFile();
    const line = Number(q.trim());
    if (!file || !Number.isInteger(line) || line < 1) return [];
    const last = file.content.split("\n").length;
    const to = Math.min(line, last);
    return [
      { name: file.name, items: [{ key: "line", group: file.name, title: `Line ${to} of ${last}`, icon: FileText, run: () => revealLine(file.id, to) }] },
    ];
  }
  if (palette.value === "files") return byGroup(rank(files.value, q, text, 50));
  // Commands that cannot run now are found by searching, after the others and with the reason
  const usable = commands.value.filter((c) => !c.disabled);
  if (!q.trim()) return byGroup(usable);
  const found = [
    ...rank(usable, q, text),
    ...rank(
      commands.value.filter((c) => c.disabled),
      q,
      text,
    ),
  ];
  if (query.value.startsWith(">")) return byGroup(found);
  return [
    ...byGroup(found.slice(0, 12)),
    ...byGroup(rank(files.value, q, text, 12)),
    ...byGroup(rank(workspaces.value, q, text, 5)),
    ...byGroup(rank(pages, q, text, 6)),
  ];
});
const items = computed(() => sections.value.flatMap((s) => s.items));
const indexOf = computed(() => new Map(items.value.map((item, i) => [item.key, i])));

const TEXT = {
  all: { title: "Search or run a command", placeholder: "Command, file, workspace or handbook page" },
  files: { title: "Go to a file", placeholder: "File name, folder or rule title" },
  line: { title: "Go to a line", placeholder: "Line number" },
};

watch(query, () => (selected.value = 0));
watch(selected, async () => {
  await nextTick();
  list.value?.querySelector('[aria-selected="true"]')?.scrollIntoView({ block: "nearest" });
});
async function reset() {
  if (!palette.value) return;
  query.value = "";
  selected.value = 0;
  await nextTick();
  input.value?.focus();
}
watch(palette, reset);
// The first press loads this component, already open
onMounted(reset);

async function run(item?: Item) {
  if (!item || item.disabled) return;
  palette.value = null;
  // The dialog lets go of the focus first. The browser still counts the key press, which the folder picker needs.
  await nextTick();
  item.run();
}

function onKey(e: KeyboardEvent) {
  const last = items.value.length - 1;
  if (e.key === "ArrowDown") selected.value = selected.value >= last ? 0 : selected.value + 1;
  else if (e.key === "ArrowUp") selected.value = selected.value <= 0 ? Math.max(last, 0) : selected.value - 1;
  else if (e.key === "Enter" && !e.isComposing) void run(items.value[selected.value]);
  else return;
  e.preventDefault();
}
</script>

<template>
  <Dialog :open="!!palette" @update:open="(open) => !open && (palette = null)">
    <DialogContent
      class="top-[12%] translate-y-0 gap-0 overflow-hidden p-0 sm:max-w-xl"
      :show-close-button="false"
      :data-sentry-mask="store.currentWorkspace.folder ? '' : undefined"
      data-test-id="command-palette"
    >
      <DialogTitle class="sr-only">{{ TEXT[palette ?? "all"].title }}</DialogTitle>
      <div class="flex items-center gap-2 border-b px-4">
        <Search class="size-4 text-muted-foreground" />
        <input
          ref="input"
          v-model="query"
          role="combobox"
          aria-expanded="true"
          aria-controls="palette-list"
          :aria-activedescendant="items.length ? `palette-${selected}` : undefined"
          :placeholder="TEXT[palette ?? 'all'].placeholder"
          :inputmode="palette === 'line' ? 'numeric' : undefined"
          class="h-12 min-w-0 flex-1 bg-transparent text-base outline-none placeholder:text-muted-foreground sm:text-sm"
          @keydown="onKey"
        />
        <kbd class="rounded border font-sans px-1.5 text-[10px] text-muted-foreground">esc</kbd>
      </div>
      <div id="palette-list" ref="list" class="max-h-[60vh] overflow-y-auto p-2" role="listbox" aria-label="Results">
        <div v-for="s in sections" :key="s.name" role="group" :aria-label="s.name">
          <div class="px-3 pt-2 pb-1 text-xs text-muted-foreground">{{ s.name }}</div>
          <button
            v-for="item in s.items"
            :id="`palette-${indexOf.get(item.key)}`"
            :key="item.key"
            type="button"
            role="option"
            tabindex="-1"
            :aria-selected="indexOf.get(item.key) === selected"
            :aria-disabled="!!item.disabled"
            class="flex w-full items-center gap-3 rounded-lg px-3 py-1.5 text-left text-sm aria-disabled:opacity-60"
            :class="indexOf.get(item.key) === selected && 'bg-accent'"
            @mousemove="selected = indexOf.get(item.key)!"
            @click="run(item)"
          >
            <component :is="item.icon" class="size-4 shrink-0 text-muted-foreground" />
            <span class="min-w-0 flex-1 truncate">
              {{ item.title }}
              <span v-if="item.disabled || item.detail" class="ml-1.5 text-xs text-muted-foreground">{{ item.disabled || item.detail }}</span>
            </span>
            <span v-if="item.keys" class="flex shrink-0 gap-0.5 max-sm:hidden">
              <kbd v-for="k in item.keys" :key="k" class="font-sans min-w-5 rounded border px-1 text-center text-[10px] text-muted-foreground">{{ k }}</kbd>
            </span>
          </button>
        </div>
        <p v-if="!items.length && (palette !== 'line' || query.trim())" class="px-3 py-8 text-center text-sm text-muted-foreground">
          {{ query.trim() ? `No results for "${query}"` : "This workspace has no files yet." }}
        </p>
      </div>
    </DialogContent>
  </Dialog>
</template>
