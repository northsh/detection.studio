<script lang="ts" setup>
/** The query's hints as a list, for a keyboard and for a mark that is out of view. */
import { PhLightbulb } from "@phosphor-icons/vue";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import { Button } from "@/components/ui/button";
import HintItems from "@/components/workbench/HintItems.vue";
import { useQueryHints } from "@/composables/useQueryHints";

const { hints, hidden, showHidden } = useQueryHints();
</script>

<template>
  <DropdownMenu v-if="hints.length || hidden" :modal="false">
    <DropdownMenuTrigger as-child>
      <Button variant="ghost" size="sm" class="h-6 gap-1 px-1.5! text-xs tabular-nums pointer-coarse:h-8" data-test-id="query-hints" title="Query hints">
        <PhLightbulb weight="duotone" class="size-4" :class="hints.length ? 'text-amber-500 dark:text-amber-400' : 'text-muted-foreground'" />
        <template v-if="hints.length">{{ hints.length }}</template>
        <span class="sr-only">{{ hints.length === 1 ? "hint" : "hints" }}</span>
      </Button>
    </DropdownMenuTrigger>
    <DropdownMenuContent class="w-72" align="end" :collision-padding="8">
      <template v-for="(hint, i) in hints" :key="hint.id">
        <DropdownMenuSeparator v-if="i" />
        <HintItems :hint="hint" />
      </template>
      <DropdownMenuSeparator v-if="hints.length && hidden" />
      <DropdownMenuItem v-if="hidden" @select="showHidden">Show hidden hints</DropdownMenuItem>
    </DropdownMenuContent>
  </DropdownMenu>
</template>
