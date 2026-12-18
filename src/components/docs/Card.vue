<script setup lang="ts">
/** A link card: a track, a next step. `icon` names an image in /images/docs or a SIEM id. */
import { ArrowRight } from "lucide-vue-next";

defineProps<{ title: string; href: string; icon?: string; tag?: string }>();
</script>

<template>
  <router-link
    :to="href"
    class="docs-card group relative flex flex-col gap-1 rounded-xl border bg-card p-4 transition-colors hover:border-primary/40 hover:bg-primary/[0.03]"
  >
    <div class="flex items-center gap-2">
      <span class="text-sm font-semibold">{{ title }}</span>
      <span v-if="tag" class="rounded-full border px-1.5 text-[10px] font-medium text-muted-foreground">{{ tag }}</span>
      <ArrowRight class="ml-auto size-4 text-muted-foreground transition-transform group-hover:translate-x-0.5 group-hover:text-primary" />
    </div>
    <div class="text-sm text-muted-foreground"><slot /></div>
  </router-link>
</template>
