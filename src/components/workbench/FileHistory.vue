<script setup lang="ts">
/** The versions of the open file, with what changed since the chosen one, or in it */
import { computed, nextTick, ref, shallowRef, watch } from "vue";
import { highlightText, languages } from "prism-code-editor/prism";
import "prism-code-editor/prism/languages/yaml";
import { PhArrowCounterClockwise, PhCopy, PhTag, PhArrowsOutLineVertical, PhX } from "@phosphor-icons/vue";
import { toast } from "vue-sonner";
import { restoreVersion, showHistory } from "@/composables/useFileHistory";
import { historyLasts, historyOn, historyRevision, keyOf, nameVersion, versionsOf } from "@/lib/history/history";
import { countChanges, diffLines, toHunks, type Reason, type Version } from "@/lib/history/versions";
import { useWorkspaceStore } from "@/stores/WorkspaceStore";

const store = useWorkspaceStore();
const workspace = computed(() => store.currentWorkspace);
const file = computed(() => workspace.value.fileStore().getActiveFile());
const key = computed(() => file.value && keyOf(file.value));

const REASONS: Record<Reason, string> = {
  before: "Before editing",
  edit: "Edited",
  saved: "Saved",
  disk: "Changed on disk",
  restored: "Restored",
  deleted: "Deleted",
};

const versions = shallowRef<Version[] | null>(null);
const chosenId = ref<number | null>(null);
watch(
  [() => workspace.value.id, key, historyRevision],
  async ([id, k], before) => {
    const other = id !== before[0] || k !== before[1];
    if (other) {
      versions.value = null;
      chosenId.value = null;
    }
    const list = k ? await versionsOf(id, k).catch(() => []) : [];
    if (id !== workspace.value.id || k !== key.value) return;
    versions.value = list;
    // The last text that was not this one is what people come for
    if (!list.some((v) => v.id === chosenId.value)) chosenId.value = (list.find((v) => v.text !== file.value?.content) ?? list[0])?.id ?? null;
  },
  { immediate: true },
);

const rows = computed(() =>
  (versions.value ?? []).map((version, i, all) => {
    const before = all[i + 1];
    return {
      version,
      ...(before ? countChanges(diffLines(before.text, version.text)) : { added: 0, removed: 0 }),
      now: version.text === file.value?.content && all.findIndex((v) => v.text === version.text) === i,
      day: i === 0 || dayOf(all[i - 1].at) !== dayOf(version.at) ? dayName(version.at) : "",
    };
  }),
);
const index = computed(() => rows.value.findIndex((r) => r.version.id === chosenId.value));
const chosen = computed(() => rows.value[index.value]?.version);
const previous = computed(() => rows.value[index.value + 1]?.version);

const dayOf = (at: number) => new Date(at).toDateString();
function dayName(at: number) {
  if (dayOf(at) === dayOf(Date.now())) return "Today";
  if (dayOf(at) === dayOf(Date.now() - 864e5)) return "Yesterday";
  return new Date(at).toLocaleDateString("en", { weekday: "short", day: "numeric", month: "short", year: "numeric" });
}
const time = (at: number) => new Date(at).toLocaleTimeString("en", { hour: "2-digit", minute: "2-digit", hour12: false });

// ── The difference ──────────────────────────────────────────────
const against = ref<"now" | "before">("now");
const diff = computed(() => {
  if (!chosen.value) return [];
  if (against.value === "before") return diffLines(previous.value?.text ?? "", chosen.value.text);
  return diffLines(chosen.value.text, file.value?.content ?? "");
});
const totals = computed(() => countChanges(diff.value));
const hunks = computed(() => toHunks(diff.value));
const unfolded = ref(new Set<number>());
watch([chosenId, against], () => (unfolded.value = new Set()));
const html = (text: string) => highlightText(text, languages.yaml);

// ── Moving and acting ───────────────────────────────────────────
const list = ref<HTMLElement | null>(null);
async function onKey(e: KeyboardEvent) {
  const to = { ArrowDown: index.value + 1, ArrowUp: index.value - 1, Home: 0, End: rows.value.length - 1 }[e.key];
  if (to === undefined) return;
  e.preventDefault();
  const row = rows.value[Math.max(0, Math.min(rows.value.length - 1, to))];
  if (!row) return;
  chosenId.value = row.version.id;
  await nextTick();
  list.value?.querySelector('[aria-selected="true"]')?.scrollIntoView({ block: "nearest" });
}
async function copy() {
  try {
    await navigator.clipboard.writeText(chosen.value!.text);
    toast("Version copied");
  } catch {
    toast.error("The version was not copied", { description: "The browser refused access to the clipboard." });
  }
}
const naming = ref<string | null>(null);
const nameInput = ref<HTMLInputElement | null>(null);
watch(chosenId, () => (naming.value = null));
async function startNaming() {
  naming.value = chosen.value?.label ?? "";
  await nextTick();
  nameInput.value?.select();
}
async function saveName() {
  const label = naming.value;
  naming.value = null;
  if (label !== null && chosen.value) await nameVersion(chosen.value, label);
}
</script>

<template>
  <div class="@container flex min-h-0 flex-1 flex-col text-xs" data-test-id="file-history">
    <div v-if="!rows.length" class="m-auto max-w-80 p-6 text-center text-muted-foreground">
      <template v-if="!historyOn"
        >File history is turned off. <router-link to="/settings" class="text-primary hover:underline">Settings</router-link> turns it on.</template
      >
      <template v-else-if="versions">Earlier versions of {{ file?.name }} appear here once you edit it. They are kept in this browser.</template>
      <button v-if="versions" type="button" class="pane-button mx-auto mt-3 border px-2!" @click="showHistory(false)">Back to the editor</button>
    </div>

    <div v-else class="flex min-h-0 flex-1 flex-col @xl:flex-row">
      <div
        ref="list"
        class="max-h-[40%] shrink-0 overflow-y-auto border-b outline-none focus-visible:ring-1 focus-visible:ring-ring focus-visible:ring-inset @xl:max-h-none @xl:w-60 @xl:border-r @xl:border-b-0"
        role="listbox"
        aria-label="Versions"
        tabindex="0"
        @keydown="onKey"
      >
        <template v-for="{ version, added, removed, now, day } in rows" :key="version.id">
          <p v-if="day" class="sticky top-0 z-1 bg-(--pane-bar) px-3 py-1 font-semibold" role="presentation">{{ day }}</p>
          <div
            role="option"
            :aria-selected="version.id === chosenId"
            class="flex cursor-default items-baseline gap-2 px-3 py-1 select-none"
            :class="version.id === chosenId ? 'bg-primary/15' : 'hover:bg-muted/70'"
            :title="new Date(version.at).toLocaleString('en')"
            @click="chosenId = version.id"
          >
            <span class="shrink-0 tabular-nums text-muted-foreground">{{ time(version.at) }}</span>
            <span class="min-w-0 flex-1 truncate" :class="version.label && 'font-semibold'">{{ version.label ?? REASONS[version.reason] }}</span>
            <span v-if="now" class="shrink-0 text-muted-foreground">Now</span>
            <span v-if="added || removed" class="shrink-0 tabular-nums">
              <span v-if="added" class="text-green-700 dark:text-green-400">+{{ added }}</span
              >{{ added && removed ? " " : "" }}<span v-if="removed" class="text-red-700 dark:text-red-400">−{{ removed }}</span>
            </span>
          </div>
        </template>
        <p v-if="!historyLasts" class="px-3 py-2 text-muted-foreground">This browser has no storage for versions. They last until the tab closes.</p>
      </div>

      <div v-if="chosen" class="flex min-h-0 min-w-0 flex-1 flex-col">
        <div class="flex shrink-0 flex-wrap items-center gap-1 border-b py-1 pr-1 pl-2">
          <div role="group" aria-label="Changes shown" class="flex rounded-sm border">
            <button
              v-for="[id, label] in [
                ['now', 'Since this version'],
                ['before', 'In this version'],
              ] as const"
              :key="id"
              type="button"
              class="h-5.5 px-2"
              :class="against === id ? 'bg-muted font-medium' : 'text-muted-foreground hover:text-foreground'"
              :aria-pressed="against === id"
              @click="against = id"
            >
              {{ label }}
            </button>
          </div>
          <span class="px-1 tabular-nums text-muted-foreground">
            {{ totals.added || totals.removed ? `${totals.added} added, ${totals.removed} removed` : "Same text" }}
          </span>
          <span class="ml-auto flex items-center">
            <form v-if="naming !== null" class="flex items-center" @submit.prevent="saveName">
              <input
                ref="nameInput"
                v-model="naming"
                maxlength="60"
                placeholder="Name of the version"
                class="h-6 w-40 rounded-sm border bg-background px-1.5 outline-none focus:border-primary"
                @keydown.esc.stop="naming = null"
              />
              <button type="submit" class="pane-button px-1.5!">Save</button>
            </form>
            <button v-else type="button" class="pane-button px-1.5!" @click="startNaming"><PhTag />{{ chosen.label ? "Rename" : "Name" }}</button>
            <button type="button" class="pane-button" title="Copy the version" aria-label="Copy the version" @click="copy"><PhCopy /></button>
            <button
              type="button"
              class="pane-button px-1.5! text-foreground! disabled:opacity-45"
              :disabled="chosen.text === file?.content"
              @click="restoreVersion(workspace, chosen)"
            >
              <PhArrowCounterClockwise />Restore
            </button>
            <button type="button" class="pane-button" title="Back to the editor" aria-label="Back to the editor" @click="showHistory(false)"><PhX /></button>
          </span>
        </div>
        <div class="min-h-0 flex-1 overflow-auto bg-(--code-tab) py-1 font-mono leading-5" data-test-id="history-diff">
          <div class="w-max min-w-full">
            <template v-for="(hunk, i) in hunks" :key="i">
              <button
                v-if="'hidden' in hunk && !unfolded.has(i)"
                type="button"
                class="sticky left-0 flex items-center gap-2 px-3 py-0.5 font-sans text-muted-foreground hover:text-foreground"
                @click="unfolded = new Set([...unfolded, i])"
              >
                <PhArrowsOutLineVertical class="size-3.5" />{{ hunk.hidden.length }} unchanged lines
              </button>
              <div
                v-for="(line, n) in 'hidden' in hunk ? (unfolded.has(i) ? hunk.hidden : []) : hunk.lines"
                :key="`${i}-${n}`"
                class="flex whitespace-pre"
                :class="{ 'bg-green-500/15': line.kind === 'add', 'bg-red-500/15': line.kind === 'del' }"
              >
                <span class="w-10 shrink-0 pr-1 text-right text-muted-foreground/70 select-none">{{ line.old }}</span>
                <span class="w-10 shrink-0 pr-1 text-right text-muted-foreground/70 select-none">{{ line.new }}</span>
                <span class="w-5 shrink-0 text-center select-none">{{ line.kind === "add" ? "+" : line.kind === "del" ? "−" : "" }}</span>
                <!-- highlightText escapes the text it marks up -->
                <!-- eslint-disable-next-line vue/no-v-html -->
                <code class="language-yaml pr-4" v-html="html(line.text)"></code>
              </div>
            </template>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>
