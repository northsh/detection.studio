<script setup lang="ts">
/** ⌘K search over page titles, descriptions and headings. */
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from "vue";
import { useRouter } from "vue-router";
import { Search, CornerDownLeft, Hash, FileText } from "lucide-vue-next";
import { Dialog, DialogContent, DialogTitle } from "@/components/ui/dialog";
import { PAGES } from "@/docs/nav";
import { prefetchRoute } from "@/lib/prefetch";

const open = defineModel<boolean>("open", { default: false });
const router = useRouter();
const query = ref("");
const selected = ref(0);
const input = ref<HTMLInputElement | null>(null);

interface Entry {
  url: string;
  title: string;
  section?: string;
  group?: string;
  text: string;
}

const raws = import.meta.glob<string>("../../docs/pages/**/*.md", { query: "?raw", import: "default" });
const headingEntries = ref<Entry[]>([]);
let loaded = false;

async function loadHeadings() {
  if (loaded) return;
  loaded = true;
  const entries: Entry[] = [];
  for (const page of PAGES) {
    const load = raws[page.file.replace("./pages/", "../../docs/pages/")];
    if (!load) continue;
    const raw = await load();
    for (const m of raw.matchAll(/^#{2,3}\s+(.+)$/gm)) {
      const section = m[1].trim();
      const id = section
        .toLowerCase()
        .replace(/[^\w\s-]/g, "")
        .trim()
        .replace(/\s+/g, "-");
      entries.push({ url: `${page.url}#${id}`, title: page.frontmatter.title, section, group: page.group, text: section.toLowerCase() });
    }
  }
  headingEntries.value = entries;
}

const pageEntries = computed<Entry[]>(() =>
  PAGES.map((p) => ({
    url: p.url,
    title: p.frontmatter.title,
    group: p.group,
    text: `${p.frontmatter.title} ${p.frontmatter.description ?? ""} ${p.group ?? ""}`.toLowerCase(),
  })),
);

const results = computed(() => {
  const words = query.value.toLowerCase().split(/\s+/).filter(Boolean);
  const all = [...pageEntries.value, ...headingEntries.value];
  if (!words.length) return pageEntries.value.slice(0, 8);
  return all.filter((e) => words.every((w) => e.text.includes(w) || e.title.toLowerCase().includes(w))).slice(0, 12);
});

watch(query, () => (selected.value = 0));
// Load the selected result's page chunk before Enter
watch([open, results, selected], () => {
  const url = open.value ? results.value[selected.value]?.url : undefined;
  if (url) prefetchRoute(router, url);
});
watch(open, async (v) => {
  if (!v) return;
  query.value = "";
  loadHeadings();
  await nextTick();
  input.value?.focus();
});

function go(entry?: Entry) {
  if (!entry) return;
  open.value = false;
  router.push(entry.url);
}

function onKey(e: KeyboardEvent) {
  if (e.key === "ArrowDown") {
    selected.value = Math.min(selected.value + 1, results.value.length - 1);
    e.preventDefault();
  } else if (e.key === "ArrowUp") {
    selected.value = Math.max(selected.value - 1, 0);
    e.preventDefault();
  } else if (e.key === "Enter") {
    go(results.value[selected.value]);
  }
}

function shortcut(e: KeyboardEvent) {
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
    e.preventDefault();
    open.value = !open.value;
  } else if (e.key === "/" && !open.value && !(e.target instanceof HTMLElement && e.target.closest("input, textarea, [contenteditable]"))) {
    e.preventDefault();
    open.value = true;
  }
}
onMounted(() => window.addEventListener("keydown", shortcut));
onBeforeUnmount(() => window.removeEventListener("keydown", shortcut));
</script>

<template>
  <Dialog v-model:open="open">
    <DialogContent class="top-[15%] translate-y-0 gap-0 overflow-hidden p-0 sm:max-w-xl" :show-close-button="false">
      <DialogTitle class="sr-only">Search the docs</DialogTitle>
      <div class="flex items-center gap-2 border-b px-4">
        <Search class="size-4 text-muted-foreground" />
        <input
          ref="input"
          v-model="query"
          placeholder="Search the docs"
          class="h-12 flex-1 bg-transparent text-sm outline-none placeholder:text-muted-foreground"
          data-test-id="docs-search-input"
          @keydown="onKey"
        />
        <kbd class="rounded border px-1.5 font-mono text-[10px] text-muted-foreground">esc</kbd>
      </div>
      <ul class="max-h-[60vh] overflow-y-auto p-2" role="listbox">
        <li v-for="(r, i) in results" :key="r.url" role="option" :aria-selected="i === selected">
          <button
            type="button"
            class="flex w-full items-center gap-3 rounded-lg px-3 py-2 text-left"
            :class="i === selected ? 'bg-accent' : ''"
            @mousemove="selected = i"
            @click="go(r)"
          >
            <Hash v-if="r.section" class="size-4 shrink-0 text-muted-foreground" />
            <FileText v-else class="size-4 shrink-0 text-muted-foreground" />
            <span class="min-w-0 flex-1">
              <span class="block truncate text-sm font-medium">{{ r.section ?? r.title }}</span>
              <span class="block truncate text-xs text-muted-foreground">{{ r.section ? r.title : r.group }}</span>
            </span>
            <CornerDownLeft v-if="i === selected" class="size-3.5 text-muted-foreground" />
          </button>
        </li>
        <li v-if="!results.length" class="px-3 py-8 text-center text-sm text-muted-foreground">No results for "{{ query }}"</li>
      </ul>
    </DialogContent>
  </Dialog>
</template>
