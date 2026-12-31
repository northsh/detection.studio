<script lang="ts" setup>
import { onMounted, onBeforeUnmount, useTemplateRef, watch } from "vue";
import { useAppColorMode } from "@/composables/useAppColorMode";
import type { PrismEditor } from "prism-code-editor";
import { highlightSelectionMatches, searchWidget } from "prism-code-editor/search";
import { defaultCommands } from "prism-code-editor/commands";
import { cursorPosition } from "prism-code-editor/cursor";
import { copyButton } from "prism-code-editor/copy-button";
import { matchTags } from "prism-code-editor/match-tags";
import { highlightBracketPairs } from "prism-code-editor/highlight-brackets";
import { indentGuides } from "prism-code-editor/guides";
import { createEditor } from "prism-code-editor";
import { setSelection } from "prism-code-editor/utils";
import { valueRange } from "@/lib/reveal";
import { autoComplete, fuzzyFilter } from "prism-code-editor/autocomplete";

// Import Sigma autocomplete (side-effect: registers completions for "yaml" language)
import "../lib/sigma/autocomplete";

// Import theme CSS as raw strings so we can swap them at runtime.
// Static imports of both CSS files would mean whichever loads last wins permanently.
import githubDarkCss from "prism-code-editor/themes/github-dark.css?inline";
import githubLightCss from "prism-code-editor/themes/github-light.css?inline";

import "prism-code-editor/search.css";
import "prism-code-editor/languages/html";
import "prism-code-editor/languages/clike";
import "prism-code-editor/languages/css";
import "prism-code-editor/languages/yaml";
import "prism-code-editor/prism/languages/markup";
import "prism-code-editor/prism/languages/css-extras";
import "prism-code-editor/prism/languages/javascript";
import "prism-code-editor/prism/languages/yaml";
import "prism-code-editor/prism/languages/splunk-spl";
import "prism-code-editor/prism/languages/json";
import "prism-code-editor/prism/languages/sql";
import "prism-code-editor/prism/languages/kusto";
import "prism-code-editor/prism/languages/ini";
import { languages } from "prism-code-editor/prism";
import { prismGrammar, QUERY_SPECS } from "@/lib/queryLanguages";
import "prism-code-editor/layout.css";
import "prism-code-editor/scrollbar.css";
import "prism-code-editor/guides.css";
import "prism-code-editor/copy-button.css";
import "prism-code-editor/autocomplete.css";
import "prism-code-editor/autocomplete-icons.css";

// Query languages Prism doesn't ship: YARA-L, UDM, ES|QL, EQL, Lucene, LogQL, LogScale, S1QL, PowerQuery
for (const [id, spec] of Object.entries(QUERY_SPECS)) languages[id] ??= prismGrammar(spec);

const { isDark } = useAppColorMode();

// Shared <style> tag for the prism theme — one per app, swapped on mode change.
let themeStyleEl: HTMLStyleElement | null = null;

function getThemeCss() {
  return isDark.value ? githubDarkCss : githubLightCss;
}

function applyTheme() {
  if (!themeStyleEl) {
    themeStyleEl = document.createElement("style");
    themeStyleEl.id = "prism-theme";
    document.head.appendChild(themeStyleEl);
  }
  themeStyleEl.textContent = getThemeCss();
}

const props = withDefaults(
  defineProps<{
    modelValue?: string;
    language?: string;
    tabSize?: string | number;
    insertSpaces?: boolean;
    lineNumbers?: boolean;
    readOnly?: boolean;
    wordWrap?: boolean;
    class?: string;
    enableAutocompletion?: boolean;
  }>(),
  {
    modelValue: "",
    language: "javascript",
    tabSize: "2",
    insertSpaces: false,
    lineNumbers: false,
    readOnly: false,
    wordWrap: false,
    class: "",
    enableAutocompletion: true,
  },
);

const emit = defineEmits<{
  "update:modelValue": [value: string];
  selectionChange: [value: string];
  ready: [editor: PrismEditor];
}>();

const editorRef = useTemplateRef("prism-editor-ref");
let editor: PrismEditor;
const cleanups: (() => void)[] = [];

onMounted(() => {
  if (!editorRef.value) return;

  // Apply the correct theme immediately on mount
  applyTheme();

  // Create extensions array with the default ones
  const extensions = [
    highlightSelectionMatches(),
    searchWidget(),
    defaultCommands(),
    copyButton(),
    matchTags(),
    highlightBracketPairs(),
    cursorPosition(),
    indentGuides(),
  ];

  // Add autocomplete extension if enabled
  if (props.enableAutocompletion) {
    extensions.push(
      autoComplete({
        filter: fuzzyFilter,
        closeOnBlur: true,
        explicitOnly: false,
        preferAbove: false,
      }),
    );
  }

  editor = createEditor(
    editorRef.value,
    {
      value: props.modelValue,
      language: props.language,
      tabSize: Number(props.tabSize),
      // YAML forbids tabs in indentation
      insertSpaces: props.insertSpaces || props.language === "yaml",
      lineNumbers: props.lineNumbers,
      readOnly: props.readOnly,
      wordWrap: props.wordWrap,
    },
    ...extensions,
  );

  editor.textarea?.addEventListener("beforeinput", () => {}, true);

  cleanups.push(
    editor.on("update", (value: string) => {
      emit("update:modelValue", value);
    }),
  );

  cleanups.push(
    editor.on("selectionChange", (_selection: unknown, value: string) => {
      emit("selectionChange", value);
    }),
  );

  emit("ready", editor);
});

/** Put the cursor at the start of a (1-based) line and scroll it into view. */
/**
 * Select [start, end) and bring it into view by scrolling the editor alone:
 * scrollIntoView and a plain focus() also scroll the page's containers, which
 * on iOS shifted the whole layout sideways.
 */
function selectAndShow(start: number, end: number) {
  if (!editor) return;
  editor.textarea?.focus({ preventScroll: true });
  setSelection(editor, start, end);
  const scroller = editor.container;
  const lineNumber = editor.value.slice(0, start).split("\n").length;
  const line = editor.lines?.[lineNumber] as HTMLElement | undefined;
  if (!line) return;
  const box = scroller.getBoundingClientRect();
  const lineBox = line.getBoundingClientRect();
  scroller.scrollTop += lineBox.top - box.top - (box.height - lineBox.height) / 2;
  // Horizontally: the selection's end, with a little room
  const caret = textPosition(line, start - (editor.value.lastIndexOf("\n", start - 1) + 1) + (end - start));
  // The line numbers take roughly the first 3.5rem
  if (caret !== null && (caret > box.right - 24 || caret < box.left + 56)) {
    scroller.scrollLeft = Math.max(0, scroller.scrollLeft + caret - (box.left + (box.width * 2) / 3));
  }
}

/** The x position of a column in a rendered line (its text is split across tokens). */
function textPosition(line: HTMLElement, column: number): number | null {
  const walker = document.createTreeWalker(line, NodeFilter.SHOW_TEXT);
  let left = column;
  for (let node = walker.nextNode(); node; node = walker.nextNode()) {
    const length = node.textContent?.length ?? 0;
    if (left <= length) {
      const range = document.createRange();
      range.setStart(node, left);
      range.setEnd(node, left);
      return range.getBoundingClientRect().left;
    }
    left -= length;
  }
  return null;
}

function goToLine(line: number): boolean {
  if (!editor) return false;
  const lines = editor.value.split("\n");
  const target = Math.min(Math.max(line, 1), lines.length);
  const offset = lines.slice(0, target - 1).reduce((sum, l) => sum + l.length + 1, 0);
  selectAndShow(offset, offset + lines[target - 1].length);
  return true;
}

/** Select the value of a YAML key (its last occurrence), for quick edits. */
function selectValue(key: string): boolean {
  if (!editor) return false;
  const range = valueRange(editor.value, key);
  if (!range) return false;
  selectAndShow(range[0], range[1]);
  return true;
}

defineExpose({ goToLine, selectValue, instance: () => editor });

onBeforeUnmount(() => {
  cleanups.forEach((cleanup) => cleanup());
  cleanups.length = 0;
  editor?.remove();
});

watch(
  () => props.modelValue,
  () => {
    if (!editor) return;
    editor.setOptions({ value: props.modelValue });
  },
);

watch(
  () => props.language,
  (newLanguage) => {
    if (!editor) return;
    editor.setOptions({ language: newLanguage, insertSpaces: props.insertSpaces || newLanguage === "yaml" });
  },
);

watch(
  () => props.wordWrap,
  (wordWrap) => editor?.setOptions({ wordWrap }),
);

// Swap the theme style tag when dark/light changes
watch(isDark, () => {
  applyTheme();
});
</script>

<template>
  <!--
    translate="no" / "notranslate": page translators (e.g. Chrome's Google Translate)
    replace text nodes with <font> wrappers. The editor keeps references to its own
    text nodes (selection-match highlights, cursor measurement), so a translated editor
    throws "Cannot read properties of null (reading 'data')" on every selection change.
    Code should never be translated anyway.
  -->
  <div ref="prism-editor-ref" :class="props.class" class="prism-editor-ref notranslate" translate="no"></div>
</template>

<style></style>
