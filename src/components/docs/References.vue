<script setup lang="ts">
/**
 * The "## References" list at the end of a docs page, as link cards
 * (markdown.ts turns the list into this component at build time). The first
 * six show, a button shows the rest, and a filter narrows them by kind.
 */
import { computed, ref } from "vue";
import { KIND_LABELS, type Reference, type ReferenceKind } from "./references";

const props = defineProps<{ data: string }>();
const fromB64 = (s: string) => new TextDecoder().decode(Uint8Array.from(atob(s), (c) => c.charCodeAt(0)));
const items: Reference[] = props.data ? JSON.parse(fromB64(props.data)) : [];

const LIMIT = 6;
const kind = ref<ReferenceKind | "all">("all");
const expanded = ref(false);

const kinds = computed(() =>
  (Object.keys(KIND_LABELS) as ReferenceKind[])
    .map((k) => ({ k, n: items.filter((i) => i.kind === k).length }))
    .filter((x) => x.n > 0),
);
const filtered = computed(() => (kind.value === "all" ? items : items.filter((i) => i.kind === kind.value)));
const shown = computed(() => (expanded.value ? filtered.value : filtered.value.slice(0, LIMIT)));
</script>

<template>
  <div class="docs-references not-prose my-4">
    <div v-if="kinds.length > 1 && items.length > LIMIT" class="mb-3 flex flex-wrap gap-x-3 gap-y-1 text-xs" role="group" aria-label="Filter references">
      <button
        type="button"
        class="ref-filter"
        :aria-pressed="kind === 'all'"
        @click="kind = 'all'"
      >
        All {{ items.length }}
      </button>
      <button
        v-for="x in kinds"
        :key="x.k"
        type="button"
        class="ref-filter"
        :aria-pressed="kind === x.k"
        @click="kind = x.k"
      >
        {{ KIND_LABELS[x.k] }} {{ x.n }}
      </button>
    </div>
    <ul class="grid gap-2 [grid-template-columns:repeat(auto-fill,minmax(15rem,1fr))]">
      <li v-for="r in shown" :key="r.url">
        <a
          :href="r.url"
          target="_blank"
          rel="noopener"
          class="block h-full rounded-xl border bg-card px-3.5 py-2.5 text-foreground no-underline transition-colors hover:border-primary/45"
        >
          <span class="block text-xs text-muted-foreground">{{ r.publisher }}</span>
          <span class="mt-0.5 block text-sm font-medium leading-snug">{{ r.title }}</span>
          <span class="mt-1 block text-xs text-muted-foreground">{{ r.domain }}</span>
        </a>
      </li>
    </ul>
    <button
      v-if="filtered.length > LIMIT"
      type="button"
      class="mt-3 text-sm text-muted-foreground underline-offset-4 hover:text-foreground hover:underline"
      :aria-expanded="expanded"
      @click="expanded = !expanded"
    >
      {{ expanded ? "Show fewer references" : `Show all ${filtered.length} references` }}
    </button>
  </div>
</template>

<style scoped>
.ref-filter { color: var(--muted-foreground); padding: 0.1rem 0; border-bottom: 1px solid transparent; }
.ref-filter:hover { color: var(--foreground); }
.ref-filter[aria-pressed="true"] { color: var(--foreground); font-weight: 500; border-bottom-color: var(--foreground); }
</style>
