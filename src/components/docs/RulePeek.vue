<script setup lang="ts">
/**
 * Hover a link to a Sigma rule on GitHub (a[data-rule], marked by markdown.ts) to
 * peek at its YAML, fetched from raw.githubusercontent.com, with buttons to open it
 * in the Studio or on GitHub. Pointer devices only: on touch screens the link opens
 * GitHub, and the flask icon beside it opens the Studio.
 */
import { computed, onBeforeUnmount, onMounted, ref } from "vue";
import { ArrowUpRight, FlaskConical, LoaderCircle } from "lucide-vue-next";
import { fetchRule, ruleTitle, studioRuleLink } from "@/lib/githubRule";

const anchor = ref<HTMLAnchorElement | null>(null);
const yaml = ref<string>();
const error = ref<string>();
const pos = ref({ top: 0, left: 0, above: false });
let showTimer: ReturnType<typeof setTimeout> | undefined;
let hideTimer: ReturnType<typeof setTimeout> | undefined;

const href = computed(() => anchor.value?.getAttribute("href") ?? "");
const studio = computed(() => studioRuleLink(anchor.value?.dataset.rule ?? "", import.meta.env.BASE_URL) ?? "#");
const title = computed(() => (yaml.value && ruleTitle(yaml.value)) || anchor.value?.textContent?.trim());

/** YAML lines with keys, comments and list dashes picked out */
const lines = computed(() =>
  (yaml.value ?? "")
    .replace(/\s+$/, "")
    .split("\n")
    .map((line) => {
      const comment = /^(\s*)(#.*)$/.exec(line);
      if (comment) return { indent: comment[1], comment: comment[2] };
      const m = /^(\s*)(- )?([\w.|-]+:(?=\s|$))?(.*)$/.exec(line)!;
      return { indent: m[1], dash: m[2], key: m[3], value: m[4] };
    }),
);

function place(a: HTMLAnchorElement) {
  const r = a.getBoundingClientRect();
  const width = Math.min(480, window.innerWidth - 24);
  const above = r.bottom + 360 > window.innerHeight && r.top > 360;
  pos.value = {
    left: Math.max(12, Math.min(r.left, window.innerWidth - width - 12)),
    top: above ? r.top - 8 : r.bottom + 8,
    above,
  };
}

function show(a: HTMLAnchorElement) {
  clearTimeout(hideTimer);
  if (anchor.value === a) return;
  clearTimeout(showTimer);
  showTimer = setTimeout(async () => {
    anchor.value = a;
    yaml.value = undefined;
    error.value = undefined;
    place(a);
    try {
      const text = await fetchRule(a.dataset.rule!);
      if (anchor.value === a) yaml.value = text;
    } catch (e) {
      if (anchor.value === a) error.value = e instanceof Error ? e.message : "The rule did not load.";
    }
  }, 250);
}

function hide() {
  clearTimeout(showTimer);
  clearTimeout(hideTimer);
  hideTimer = setTimeout(() => (anchor.value = null), 200);
}

const ruleLink = (e: Event) => (e.target as Element | null)?.closest?.<HTMLAnchorElement>("a[data-rule]") ?? null;
const onOver = (e: Event) => {
  const a = ruleLink(e);
  if (a) show(a);
};
const onOut = (e: Event) => {
  if (ruleLink(e)) hide();
};
const onKey = (e: KeyboardEvent) => e.key === "Escape" && (anchor.value = null);

let hoverable = false;
onMounted(() => {
  hoverable = window.matchMedia("(hover: hover) and (pointer: fine)").matches;
  if (!hoverable) return;
  document.addEventListener("mouseover", onOver);
  document.addEventListener("mouseout", onOut);
  document.addEventListener("focusin", onOver);
  document.addEventListener("focusout", onOut);
  window.addEventListener("keydown", onKey);
  window.addEventListener("scroll", hide, { passive: true });
});
onBeforeUnmount(() => {
  document.removeEventListener("mouseover", onOver);
  document.removeEventListener("mouseout", onOut);
  document.removeEventListener("focusin", onOver);
  document.removeEventListener("focusout", onOut);
  window.removeEventListener("keydown", onKey);
  window.removeEventListener("scroll", hide);
  clearTimeout(showTimer);
  clearTimeout(hideTimer);
});
</script>

<template>
  <Teleport to="body">
    <div
      v-if="anchor"
      role="dialog"
      :aria-label="`Preview of ${title}`"
      class="fixed z-50 flex w-[min(30rem,calc(100vw-1.5rem))] flex-col overflow-hidden rounded-xl border bg-popover text-popover-foreground shadow-xl"
      :style="{ left: `${pos.left}px`, top: `${pos.top}px`, transform: pos.above ? 'translateY(-100%)' : undefined }"
      data-test-id="rule-peek"
      @mouseenter="show(anchor!)"
      @mouseleave="hide"
    >
      <div class="flex items-center gap-2 border-b px-3 py-2">
        <span class="min-w-0 flex-1 truncate text-sm font-semibold">{{ title }}</span>
        <a
          :href="studio"
          class="inline-flex shrink-0 items-center gap-1.5 rounded-md bg-foreground px-2.5 py-1 text-xs font-medium text-background hover:opacity-90"
        >
          <FlaskConical class="size-3.5" /> Open in Studio
        </a>
        <a
          :href="href"
          target="_blank"
          rel="noopener"
          class="inline-flex shrink-0 items-center gap-1 rounded-md border px-2 py-1 text-xs font-medium hover:bg-muted"
        >
          GitHub <ArrowUpRight class="size-3.5" />
        </a>
      </div>
      <div v-if="error" class="px-3 py-4 text-sm text-destructive">{{ error }}</div>
      <div v-else-if="!yaml" class="flex items-center gap-2 px-3 py-4 text-sm text-muted-foreground">
        <LoaderCircle class="size-4 animate-spin" /> Loading the rule from GitHub
      </div>
      <pre
        v-else
        class="max-h-80 overflow-auto px-3 py-2.5 font-mono text-[11.5px] leading-[1.55]"
      ><template v-for="(l, i) in lines" :key="i"><span>{{ l.indent }}</span><span v-if="l.comment" class="text-muted-foreground">{{ l.comment }}</span><template v-else><span v-if="l.dash" class="text-muted-foreground">{{ l.dash }}</span><span v-if="l.key" class="text-primary">{{ l.key }}</span><span>{{ l.value }}</span></template>{{ "\n" }}</template></pre>
    </div>
  </Teleport>
</template>
