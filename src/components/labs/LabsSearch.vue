<script setup lang="ts">
/** The search box of the list. It offers the tactics and techniques that fit what is typed */
import { computed, ref, useTemplateRef, watch } from "vue";
import { useEventListener } from "@vueuse/core";
import { Search, X } from "lucide-vue-next";
import { Input } from "@/components/ui/input";
import RuleGroupIcon from "@/components/sigma/RuleGroupIcon.vue";
import { markWords, suggest, tacticColor, type LabsIndex, type LabsSuggestion } from "@/lib/labs";

const props = defineProps<{ data?: LabsIndex }>();
const text = defineModel<string>({ required: true });
const emit = defineEmits<{ pick: [LabsSuggestion] }>();

const box = useTemplateRef<HTMLElement>("box");
const open = ref(false);
const at = ref(-1);
const options = computed(() => (props.data && open.value ? suggest(props.data, text.value) : []));
watch(text, () => (at.value = -1));

function pick(option: LabsSuggestion) {
  open.value = false;
  at.value = -1;
  emit("pick", option);
}
function onKey(e: KeyboardEvent) {
  const n = options.value.length;
  if (e.key === "Escape") {
    if (n) open.value = false;
    else text.value = "";
  } else if (e.key === "Enter") {
    if (options.value[at.value]) pick(options.value[at.value]);
    open.value = false;
  } else if (n && (e.key === "ArrowDown" || e.key === "ArrowUp")) {
    // -1 is the box itself
    at.value = ((at.value + (e.key === "ArrowDown" ? 2 : 0) + n + 1) % (n + 1)) - 1;
  } else return;
  e.preventDefault();
}
const input = () => box.value?.querySelector("input");
// As on GitHub, a slash goes to the search
useEventListener("keydown", (e: KeyboardEvent) => {
  if (e.key !== "/" || e.ctrlKey || e.metaKey || e.altKey || (e.target as HTMLElement).closest("input, textarea, select, [contenteditable]")) return;
  e.preventDefault();
  input()?.focus();
});
</script>

<template>
  <div ref="box" class="relative" @focusout="open = box?.contains($event.relatedTarget as Node) ?? false">
    <Search class="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted-foreground" aria-hidden="true" />
    <Input
      v-model="text"
      type="text"
      role="combobox"
      autocomplete="off"
      enterkeyhint="search"
      class="h-10 px-9"
      placeholder="Search tests, techniques, tactics"
      aria-label="Search recordings"
      aria-controls="labs-suggestions"
      :aria-expanded="options.length > 0"
      :aria-activedescendant="at >= 0 ? `labs-suggestion-${at}` : undefined"
      @input="open = true"
      @keydown="onKey"
    />
    <button
      v-if="text"
      type="button"
      class="absolute top-0 right-0 flex size-10 items-center justify-center text-muted-foreground hover:text-foreground"
      aria-label="Clear the search"
      @click="((text = ''), input()?.focus())"
    >
      <X class="size-4" />
    </button>
    <kbd
      v-else
      class="pointer-events-none absolute top-1/2 right-3 -translate-y-1/2 rounded border px-1.5 font-sans text-xs text-muted-foreground pointer-coarse:hidden"
      aria-hidden="true"
      >/</kbd
    >
    <ul
      v-show="options.length"
      id="labs-suggestions"
      role="listbox"
      aria-label="Tactics and techniques"
      class="absolute inset-x-0 top-full z-30 mt-1 max-h-80 overflow-y-auto rounded-md border bg-popover p-1 text-sm shadow-md"
    >
      <li
        v-for="(o, i) in options"
        :id="`labs-suggestion-${i}`"
        :key="o.kind + o.id"
        role="option"
        :aria-selected="i === at"
        class="flex min-h-9 cursor-pointer items-center gap-2 rounded-sm px-2 pointer-coarse:min-h-11"
        :class="i === at ? 'bg-accent' : 'hover:bg-accent/60'"
        @mousedown.prevent
        @click="pick(o)"
      >
        <RuleGroupIcon v-if="o.kind === 'tactic'" :icon="{ kind: 'tactic', name: o.id }" :style="{ color: tacticColor(o.id) }" />
        <span v-else class="w-19 shrink-0 tabular-nums text-muted-foreground">{{ o.id }}</span>
        <span class="truncate"
          ><template v-for="(p, k) in markWords(o.label, text)" :key="k"
            ><b v-if="p.hit" class="font-semibold">{{ p.text }}</b
            ><template v-else>{{ p.text }}</template></template
          ></span
        >
        <span class="ml-auto shrink-0 pl-2 tabular-nums text-muted-foreground">{{ o.count }} {{ o.count === 1 ? "test" : "tests" }}</span>
      </li>
    </ul>
  </div>
</template>
