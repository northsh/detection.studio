<script setup lang="ts">
/** A test's command or an event, in the Studio's editor */
import { computed } from "vue";
import "prism-code-editor/prism/languages/bash";
import "prism-code-editor/prism/languages/batch";
import "prism-code-editor/prism/languages/powershell";
import PrismEditor from "@/components/PrismEditor.vue";

const props = defineProps<{ code: string; shell: string }>();
const LANGUAGES: Record<string, string> = { powershell: "powershell", command_prompt: "batch", bash: "bash", sh: "bash", json: "json" };
const language = computed(() => LANGUAGES[props.shell] ?? "text");
</script>

<template>
  <div class="lab-code min-h-0 overflow-auto border bg-(--code-tab) text-[13px]">
    <PrismEditor :model-value="code.trimEnd()" :language="language" :read-only="true" :word-wrap="true" :line-numbers="true" :enable-autocompletion="false" />
  </div>
</template>
