<script setup lang="ts">
/** A link card: a track, a next step. `icon` names an icon in src/docs/icons.ts. */
import { ArrowRight, ArrowUpRight } from "lucide-vue-next";
import IconTile from "./IconTile.vue";

const props = defineProps<{ title: string; href: string; icon?: string; tag?: string }>();
/** Off-site cards open in a new tab */
const external = /^https?:\/\//.test(props.href);
</script>

<template>
  <component
    :is="external ? 'a' : 'router-link'"
    v-bind="external ? { href, target: '_blank', rel: 'noopener' } : { to: href }"
    class="docs-card group relative flex items-start gap-3 rounded-xl border bg-card p-4 shadow-xs transition-all hover:-translate-y-px hover:border-primary/30 hover:shadow-md hover:shadow-primary/5"
  >
    <IconTile v-if="icon" :name="icon" />
    <div class="min-w-0 flex-1">
      <div class="flex items-center gap-2">
        <span class="text-sm font-semibold text-foreground">{{ title }}</span>
        <span v-if="tag" class="rounded-full bg-muted px-1.5 py-px text-[10px] font-medium text-muted-foreground">{{ tag }}</span>
        <ArrowUpRight v-if="external" class="ml-auto size-4 shrink-0 text-muted-foreground/60 transition-colors group-hover:text-primary" />
        <ArrowRight v-else class="ml-auto size-4 shrink-0 text-muted-foreground/60 transition-all group-hover:translate-x-0.5 group-hover:text-primary" />
      </div>
      <div class="mt-0.5 text-sm leading-snug text-muted-foreground"><slot /></div>
    </div>
  </component>
</template>
