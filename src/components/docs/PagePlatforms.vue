<script setup lang="ts">
/**
 * The platforms a page applies to (src/docs/pagePlatforms.ts): the first three
 * logos, then a count that opens the full list and the reason on hover or tap.
 */
import { computed, ref } from "vue";
import { HoverCardContent, HoverCardPortal, HoverCardRoot, HoverCardTrigger } from "reka-ui";
import IconTile from "./IconTile.vue";
import { applicabilityOf } from "@/lib/docsPlatforms";

const SHOWN = 3;

const props = defineProps<{ path: string }>();
const applies = computed(() => applicabilityOf(props.path));
const shown = computed(() => applies.value?.platforms.slice(0, SHOWN) ?? []);
const more = computed(() => Math.max(0, (applies.value?.platforms.length ?? 0) - SHOWN));
const open = ref(false);
</script>

<template>
  <span v-if="applies" class="inline-flex items-center gap-1" data-test-id="docs-platforms">
    <router-link v-for="p in shown" :key="p.id" :to="p.url" :title="p.name" :aria-label="`${p.name} guide`" class="rounded-md hover:opacity-80">
      <IconTile :name="p.icon" size="sm" />
    </router-link>
    <HoverCardRoot v-model:open="open" :open-delay="150" :close-delay="100">
      <HoverCardTrigger as-child>
        <button
          type="button"
          class="h-5 rounded-md px-1 text-xs font-medium text-muted-foreground tabular-nums hover:bg-muted hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
          :aria-label="applies.every ? 'Applies to every SIEM, show the list' : `Applies to ${applies.platforms.length} platforms, show the list`"
          @click="open = !open"
        >
          {{ more ? `+${more}` : "Why" }}
        </button>
      </HoverCardTrigger>
      <HoverCardPortal>
        <HoverCardContent
          align="end"
          :side-offset="6"
          class="z-50 w-80 rounded-lg border bg-popover p-3 text-popover-foreground shadow-md outline-hidden data-[state=closed]:animate-out data-[state=closed]:fade-out-0 data-[state=open]:animate-in data-[state=open]:fade-in-0"
        >
          <p class="text-xs font-medium text-muted-foreground">{{ applies.every ? "Applies to every SIEM" : "Applies to" }}</p>
          <ul class="mt-2 grid grid-cols-2 gap-x-2 gap-y-1">
            <li v-for="p in applies.platforms" :key="p.id">
              <router-link :to="p.url" class="flex items-center gap-1.5 rounded-md py-0.5 text-[13px] hover:underline" @click="open = false">
                <IconTile :name="p.icon" size="sm" />
                <span class="truncate">{{ p.name }}</span>
              </router-link>
            </li>
          </ul>
          <p class="mt-3 border-t pt-2 text-xs text-muted-foreground text-pretty">{{ applies.why }}.</p>
        </HoverCardContent>
      </HoverCardPortal>
    </HoverCardRoot>
  </span>
</template>
