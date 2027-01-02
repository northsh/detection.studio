<script lang="ts" setup>
import { useWorkspaceStore } from "@/stores/WorkspaceStore.ts";
import { computed, defineAsyncComponent, ref, onMounted, onBeforeUnmount, watch } from "vue";
import { supportedSiems } from "@/types/SIEMs";
import { useHead } from "@unhead/vue";
import PrismEditor from "./PrismEditor.vue";
import { ScrollArea } from "@/components/ui/scroll-area";
import BackendOutputControls from "./BackendOutputControls.vue";
import Pane from "@/components/workbench/Pane.vue";
import { PhTerminalWindow } from "@phosphor-icons/vue";
import CommandMenu from "@/components/workbench/CommandMenu.vue";
import { useStudioMenus } from "@/composables/useStudioMenus";
import type { MenuEntry } from "@/lib/commands";
import { setOutput, workbench, type OutputMode } from "@/composables/useWorkbench";
import { outputLanguageOf } from "@/lib/outputLanguage";
import { parseSigmaError } from "@/lib/sigmaError";
import FieldActionsMenu from "./FieldActionsMenu.vue";
import type { PrismEditor as PrismEditorInstance } from "prism-code-editor";
import { FIELD_TOKEN, markFieldTokens, outputNames } from "@/lib/outputFields";
import { HINT_TOKEN, markHints, type QueryHint } from "@/lib/queryHints";
import { useQueryHints } from "@/composables/useQueryHints";
import QueryHints from "@/components/workbench/QueryHints.vue";

/**
 * Head
 */
useHead({
  title: "Detection Studio | detection.studio",
  meta: [
    {
      name: "description",
      content: "Design, build and share detection rules for your security tools.",
    },
  ],
});

/**
 * Stores
 */
const workspace = useWorkspaceStore();
const sigma = computed(() => workspace.currentWorkspace?.sigmaStore());

const isReady = computed(() => {
  return sigma.value.isReady;
});

/**
 * Loading messages
 */
const loadingMessages = [
  // "Finding Attackers...",
  'Crafting "next-gen" Sigma rules...',
  "Hunting APT groups...",
  "Correlating suspicious events...",
  "Decoding obfuscated PowerShell...",
  "Detecting lateral movement...",
  "Analyzing behavior patterns...",
  "Investigating suspicious DNS queries...",
  "Scanning memory for IOCs...",
  "Chasing false positives away...",
  "Finding the next APT group...",
  "Decoding the latest Cobalt Strike...",
  'Hunting for the elusive "Red Team"...',
  'Searching for the next "big" threat...',
  "Going through the Sigma rule PR backlog...",
  "Sending Florian Roth an angry tweet...",
];

const index = ref(Math.floor(Math.random() * loadingMessages.length));
const currentLoadingMessage = computed(() => loadingMessages[index.value]);
let messageInterval: number | null = null;

// Cycle through messages every 3 seconds
onMounted(() => {
  messageInterval = window.setInterval(() => {
    index.value = (index.value + 1) % loadingMessages.length;
  }, 3000);
});

onBeforeUnmount(() => {
  if (messageInterval !== null) {
    clearInterval(messageInterval);
  }
});

const outputLanguage = computed(() => outputLanguageOf(sigma.value.selected_siem, sigma.value.selected_format, sigma.value.siem_query ?? ""));

/**
 * Clickable fields: the rule's fields are marked in the highlighted output.
 * The editor's textarea sits on top of the text, so clicks are hit-tested
 * against the elements underneath.
 */
const fieldNames = computed(() => outputNames(sigma.value?.siem_fields ?? []));
let outputEditor: PrismEditorInstance | null = null;
function onEditorReady(editor: PrismEditorInstance) {
  outputEditor = editor;
  editor.on("tokenize", (tokens) => {
    markFieldTokens(tokens, fieldNames.value);
    markHints(tokens, hints.value);
  });
  editor.update();
}
const { hints } = useQueryHints();
watch([fieldNames, hints], () => outputEditor?.update());

function tokenAt(event: MouseEvent, type: string): HTMLElement | null {
  // The highlighted text has pointer-events: none, so compare positions
  const root = outputEditor?.container;
  if (!root) return null;
  for (const el of root.querySelectorAll<HTMLElement>(`.token.${type}`)) {
    for (const r of el.getClientRects()) {
      if (event.clientX >= r.left && event.clientX <= r.right && event.clientY >= r.top && event.clientY <= r.bottom) {
        return el;
      }
    }
  }
  return null;
}

const hovered = ref<HTMLElement | null>(null);
function onMouseMove(event: MouseEvent) {
  const el = tokenAt(event, FIELD_TOKEN) ?? tokenAt(event, HINT_TOKEN);
  if (el === hovered.value) return;
  hovered.value?.classList.remove("ds-field-hover");
  el?.classList.add("ds-field-hover");
  hovered.value = el;
  if (outputEditor?.textarea) outputEditor.textarea.style.cursor = el ? "pointer" : "";
}
function onMouseLeave() {
  hovered.value?.classList.remove("ds-field-hover");
  hovered.value = null;
}

const actionsOpen = ref(false);
const actionsField = ref("");
const actionsHint = ref<QueryHint>();
const actionsAnchor = ref<{ left: number; top: number; width: number; height: number } | null>(null);
const panelRef = ref<HTMLElement | null>(null);
function onOutputClick(event: MouseEvent) {
  const field = tokenAt(event, FIELD_TOKEN);
  const mark = tokenAt(event, HINT_TOKEN);
  const el = field ?? mark;
  if (!el) return;
  actionsField.value = field?.textContent ?? "";
  actionsHint.value = hints.value.find((h) => mark?.classList.contains(`${HINT_TOKEN}-${h.id}`));
  const r = el.getBoundingClientRect();
  const panel = panelRef.value?.getBoundingClientRect();
  actionsAnchor.value = {
    left: r.left - (panel?.left ?? 0),
    top: r.top - (panel?.top ?? 0),
    width: r.width,
    height: r.height,
  };
  actionsOpen.value = true;
}

const { targets, formats } = useStudioMenus();
const outputMenu = (): MenuEntry[] => [
  "query.copy",
  "query.download",
  null,
  { label: "Target", entries: targets },
  { label: "Output format", entries: formats },
  null,
  "convert.compare",
  "convert.every",
  "convert.all",
  null,
  "new.filter",
  "new.pipeline",
  null,
  "view.maximise",
  "palette.open",
];

// The target's own name ("SQLite", "ES | QL"), as the SIEM picker shows it
const siem_title = computed(() => {
  const id = sigma.value.selected_siem;
  return supportedSiems.find((s) => s.id === id)?.name ?? id;
});

// Several converters are a lot to load for one query
const CompareTargets = defineAsyncComponent(() => import("@/components/workbench/CompareTargets.vue"));
const EveryTarget = defineAsyncComponent(() => import("@/components/workbench/EveryTarget.vue"));
const MODES: { id: OutputMode; label: string }[] = [
  { id: "query", label: "Query" },
  { id: "compare", label: "Compare" },
  { id: "all", label: "Every target" },
];

const parsedError = computed(() => parseSigmaError(sigma.value?.siem_conversion_error ?? ""));
const showRawError = ref(false);
</script>
<template>
  <Pane id="output" :title="workbench.output === 'query' ? siem_title : 'Output'" :icon="PhTerminalWindow" can-maximise>
    <template #bar>
      <div class="pane-tabs" role="tablist" aria-label="Output">
        <button v-for="m in MODES" :key="m.id" type="button" role="tab" :aria-selected="workbench.output === m.id" :data-output="m.id" @click="setOutput(m.id)">
          {{ m.label }}
        </button>
      </div>
    </template>
    <template #actions>
      <template v-if="workbench.output === 'query'">
        <BackendOutputControls />
        <QueryHints />
      </template>
    </template>

    <CompareTargets v-if="workbench.output === 'compare'" />
    <EveryTarget v-else-if="workbench.output === 'all'" />
    <CommandMenu :entries="outputMenu" text
      ><div v-show="workbench.output === 'query'" ref="panelRef" class="relative flex min-h-0 w-full flex-1 flex-col overflow-hidden">
        <!-- Loading overlay -->
        <Transition name="fade">
          <div
            v-if="!isReady && !sigma.siem_conversion_error"
            class="absolute inset-0 flex items-center justify-center z-10 bg-white/85 dark:bg-(--code-tab)/85"
          >
            <div class="text-center flex items-center gap-3 px-4">
              <div class="size-4 animate-spin rounded-full border-2 border-muted-foreground/30 border-t-primary"></div>
              <div class="text-xs text-muted-foreground">
                {{ currentLoadingMessage }}
              </div>
            </div>
          </div>
        </Transition>

        <div v-if="sigma.siem_conversion_error" class="absolute inset-0 flex z-10 bg-red-100/80 dark:bg-red-950/60 backdrop-blur-sm">
          <ScrollArea class="h-full w-full">
            <div class="p-6 md:p-10 space-y-4 max-w-full">
              <!-- Category badge -->
              <div class="flex items-center gap-2">
                <span
                  class="inline-flex items-center rounded-md px-2.5 py-1 text-xs font-semibold bg-red-500/10 text-red-800 ring-1 ring-red-700/20 dark:bg-red-500/15 dark:text-red-300 dark:ring-red-500/25"
                >
                  {{ parsedError.category }}
                </span>
              </div>

              <!-- Main error message -->
              <p class="text-red-900 dark:text-red-200 text-sm md:text-base font-medium leading-relaxed break-words whitespace-pre-wrap">
                {{ parsedError.message }}
              </p>

              <!-- Hint -->
              <p v-if="parsedError.hint" class="text-red-800/80 dark:text-red-300/70 text-xs md:text-sm leading-relaxed break-words whitespace-pre-wrap">
                {{ parsedError.hint }}
              </p>

              <!-- Toggle raw traceback -->
              <button
                class="text-red-700/50 dark:text-red-400/50 text-xs underline underline-offset-2 hover:text-red-800 dark:hover:text-red-300 transition-colors cursor-pointer"
                @click="showRawError = !showRawError"
              >
                {{ showRawError ? "Hide" : "Show" }} full error
              </button>
              <pre
                v-if="showRawError"
                class="text-red-800/70 dark:text-red-400/60 text-[10px] md:text-xs leading-relaxed whitespace-pre-wrap break-words overflow-x-hidden bg-red-200/50 dark:bg-red-950/30 rounded-md p-3 mt-2"
                >{{ sigma.siem_conversion_error }}</pre>
            </div>
          </ScrollArea>
        </div>

        <FieldActionsMenu v-model:open="actionsOpen" :output="actionsField" :hint="actionsHint" :anchor="actionsAnchor" />
        <PrismEditor
          id="siem-query-editor"
          @ready="onEditorReady"
          @click="onOutputClick"
          @mousemove="onMouseMove"
          @mouseleave="onMouseLeave"
          :model-value="sigma.siem_query"
          :read-only="true"
          :word-wrap="true"
          class="h-full w-full text-xs md:text-sm overflow-y-auto overflow-x-hidden bg-white dark:bg-[#0D1118]"
          :language="outputLanguage"
        /></div
    ></CommandMenu>
  </Pane>
</template>

<style>
/* Rule fields in the output can be clicked for quick actions */
#siem-query-editor .token.ds-field {
  text-decoration: underline dotted;
  text-underline-offset: 3px;
  text-decoration-color: color-mix(in oklab, currentColor 45%, transparent);
}
#siem-query-editor .token.ds-field.ds-field-hover {
  text-decoration-style: solid;
  text-decoration-color: currentColor;
  background: color-mix(in oklab, var(--color-primary) 18%, transparent);
  border-radius: 2px;
}
#siem-query-editor .token.ds-field:has(.ds-hint) {
  text-decoration: none;
}
/* A hint, which the menu of the same click explains */
#siem-query-editor .token.ds-hint {
  text-decoration: underline wavy var(--color-amber-400);
  text-decoration-thickness: 1px;
  text-underline-offset: 4px;
}
#siem-query-editor .token.ds-hint.ds-field-hover {
  background: color-mix(in oklab, var(--color-amber-400) 18%, transparent);
  border-radius: 2px;
}
</style>

<style scoped>
/* Fade transition for loading screen */
.fade-enter-active,
.fade-leave-active {
  transition: opacity 0.2s ease;
}
.fade-enter-from,
.fade-leave-to {
  opacity: 0;
}
</style>
