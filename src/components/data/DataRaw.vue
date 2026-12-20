<script lang="ts" setup>
/** The sample data as text, line by line, with a regex filter that runs in a worker. */
import { computed, onUnmounted, ref, watch } from "vue";
import { SearchIcon, XIcon } from "lucide-vue-next";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";

const props = defineProps<{ text: string }>();
const data = computed(() => ({ current_data_frame: props.text }));

function formatBytes(bytes: number) {
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KB", "MB", "GB"];
  let value = bytes / 1024;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit++;
  }
  return `${value.toFixed(value < 10 ? 1 : 0)} ${units[unit]}`;
}

// ── Raw Data tab: line-based preview with regex search (off main thread) ──

const RAW_LINES_PER_PAGE = 200;
const rawSearchQuery = ref("");
const rawSearchError = ref("");
const rawVisibleLines = ref(RAW_LINES_PER_PAGE);
const rawSearching = ref(false);

// Reactive results populated by the worker
const rawDisplayLines = ref<{ lineNo: number; text: string; html: string }[]>([]);
const rawMatchCount = ref<number | null>(null);
const totalLineCount = ref(0);

// ── Worker lifecycle ────────────────────────────────────────────────
let rawWorker: Worker | null = null;
let nextSearchId = 0;
let activeSearchId = -1; // id of the most recent request so we can ignore stale responses
let searchDebounce: ReturnType<typeof setTimeout> | null = null;
// Track the raw text we last sent so we only transfer it when it changes.
let lastSentRaw: string | undefined;

function initRawWorker() {
  if (rawWorker) return;
  rawWorker = new Worker(new URL("../../workers/rawSearchWorker.ts", import.meta.url), { type: "module" });
  rawWorker.onmessage = (e) => {
    const msg = e.data;
    // Ignore stale responses
    if (msg.id !== activeSearchId) return;

    rawSearching.value = false;

    if (msg.type === "error") {
      rawSearchError.value = msg.error;
      rawDisplayLines.value = [];
      rawMatchCount.value = null;
      return;
    }
    if (msg.type === "result") {
      rawSearchError.value = "";
      rawDisplayLines.value = msg.lines;
      rawMatchCount.value = msg.matchCount;
      totalLineCount.value = msg.totalLines;
    }
  };
}

function dispatchSearch(forceText = false) {
  if (!rawWorker) initRawWorker();

  const raw = data.value?.current_data_frame ?? "";
  const sendText = forceText || raw !== lastSentRaw;
  if (sendText) lastSentRaw = raw;

  const id = nextSearchId++;
  activeSearchId = id;
  rawSearching.value = true;

  rawWorker!.postMessage({
    type: "search",
    id,
    rawText: sendText ? raw : undefined,
    pattern: rawSearchQuery.value.trim(),
    limit: rawVisibleLines.value,
  });
}

// Debounced watcher: fires when query, visible-line limit, or underlying data changes.
function scheduleSearch(forceText = false) {
  if (searchDebounce) clearTimeout(searchDebounce);
  searchDebounce = setTimeout(() => dispatchSearch(forceText), 150);
}

watch(rawSearchQuery, () => {
  rawVisibleLines.value = RAW_LINES_PER_PAGE;
  scheduleSearch();
});

watch(rawVisibleLines, () => scheduleSearch());

// When the raw data itself changes (or on initial mount), send it to the worker.
watch(
  () => data.value?.current_data_frame,
  () => scheduleSearch(true),
  { immediate: true },
);

const rawHasMore = computed(() => {
  if (rawMatchCount.value !== null) {
    return rawMatchCount.value > rawDisplayLines.value.length;
  }
  return totalLineCount.value > rawVisibleLines.value;
});

function loadMoreRawLines() {
  rawVisibleLines.value += RAW_LINES_PER_PAGE;
}

onUnmounted(() => {
  if (searchDebounce) clearTimeout(searchDebounce);
  rawWorker?.terminate();
  rawWorker = null;
});
</script>

<template>
  <div class="flex h-full min-h-0 flex-col">
    <!-- Search bar -->
    <div class="flex h-9 shrink-0 items-center gap-3 border-b px-3">
      <div class="relative flex-1">
        <SearchIcon class="absolute left-2.5 top-1/2 -translate-y-1/2 h-3 w-3 text-muted-foreground/50" />
        <Input v-model="rawSearchQuery" class="h-7 pl-8 pr-7 text-[11px] font-mono bg-transparent border-border/60" placeholder="Filter with regex…" />
        <button
          v-if="rawSearchQuery"
          class="absolute right-2 top-1/2 -translate-y-1/2 text-muted-foreground/50 hover:text-muted-foreground transition-colors"
          @click="rawSearchQuery = ''"
        >
          <XIcon class="h-3 w-3" />
        </button>
      </div>
      <div class="flex items-center gap-3 text-[11px] text-muted-foreground/60 whitespace-nowrap tabular-nums shrink-0">
        <span>{{ formatBytes(data?.current_data_frame?.length || 0) }}</span>
        <span>{{ totalLineCount.toLocaleString() }} lines</span>
        <span v-if="rawMatchCount !== null">{{ rawMatchCount.toLocaleString() }} matches</span>
      </div>
    </div>

    <!-- Regex error -->
    <div v-if="rawSearchError" class="px-4 py-1.5 text-[11px] text-destructive border-b border-destructive/20 bg-destructive/5">
      Invalid pattern: {{ rawSearchError }}
    </div>

    <!-- Lines -->
    <div class="flex-1 min-h-0 overflow-auto">
      <table class="w-full">
        <tbody>
          <tr v-for="line in rawDisplayLines" :key="line.lineNo" class="group hover:bg-muted/20 align-top">
            <td
              class="pl-4 pr-3 py-px text-[10px] font-mono text-muted-foreground/30 select-none text-right whitespace-nowrap w-px sticky left-0 bg-background/90 backdrop-blur-sm group-hover:bg-muted/20 transition-colors"
            >
              {{ line.lineNo }}
            </td>
            <td class="pl-1 pr-4 py-px text-[11px] font-mono text-foreground/80 whitespace-pre" v-html="line.html"></td>
          </tr>
        </tbody>
      </table>

      <!-- Load more -->
      <div v-if="rawHasMore" class="flex justify-center py-4">
        <Button size="sm" variant="ghost" class="text-xs text-muted-foreground" @click="loadMoreRawLines"> Load {{ RAW_LINES_PER_PAGE }} more lines </Button>
      </div>

      <!-- Empty search -->
      <div
        v-else-if="rawSearchQuery.trim() && !rawSearchError && !rawSearching && rawDisplayLines.length === 0"
        class="flex flex-col items-center py-12 gap-2 text-muted-foreground/50"
      >
        <SearchIcon class="h-6 w-6" />
        <p class="text-xs">No lines match this pattern</p>
      </div>
    </div>
  </div>
</template>

<style scoped>
/* Search match: underline only, no fill */
:deep(mark) {
  background: transparent;
  text-decoration: underline;
  text-decoration-color: var(--primary);
  text-decoration-thickness: 1px;
  color: inherit;
  font-weight: 600;
}
</style>
