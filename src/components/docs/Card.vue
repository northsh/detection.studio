<script setup lang="ts">
/**
 * A link card. One that points at a docs page takes the page's title and icon
 * unless it sets its own: <Card href="/docs/testing">Test events for a rule.</Card>
 * `icon` names an icon in src/docs/icons.ts.
 */
import { ArrowRight, ArrowUpRight } from "lucide-vue-next";
import { computed } from "vue";
import { pageFor } from "@/docs/nav";
import IconTile from "./IconTile.vue";

const props = defineProps<{ title?: string; href: string; icon?: string; tag?: string }>();
/** Off-site cards open in a new tab */
const external = /^https?:\/\//.test(props.href);
const page = external ? undefined : pageFor(props.href.split("#")[0])?.frontmatter;
const heading = props.title ?? page?.title;
const tile = props.icon ?? page?.icon;
/** A docs card shows its page's reading time unless it sets its own tag */
const label = computed(() => {
  if (props.tag || !page?.minutes) return props.tag;
  return `${page.minutes} min`;
});
</script>

<template>
  <component
    :is="external ? 'a' : 'router-link'"
    v-bind="external ? { href, target: '_blank', rel: 'noopener' } : { to: href }"
    class="docs-card group relative flex items-start gap-3 rounded-xl border bg-card p-4 shadow-xs transition-all hover:-translate-y-px hover:border-primary/30 hover:shadow-md hover:shadow-primary/5"
  >
    <IconTile v-if="tile" :name="tile" />
    <div class="min-w-0 flex-1">
      <div class="flex items-center gap-2">
        <span class="text-sm font-semibold text-foreground">{{ heading }}</span>
        <span v-if="label" class="shrink-0 whitespace-nowrap text-xs text-muted-foreground">{{ label }}</span>
        <ArrowUpRight v-if="external" class="ml-auto size-4 shrink-0 text-muted-foreground/60 transition-colors group-hover:text-primary" />
        <ArrowRight v-else class="ml-auto size-4 shrink-0 text-muted-foreground/60 transition-all group-hover:translate-x-0.5 group-hover:text-primary" />
      </div>
      <div class="mt-0.5 text-sm leading-snug text-muted-foreground"><slot /></div>
    </div>
  </component>
</template>
