<script lang="ts" setup>
/** One hint inside a menu: what it says, and what to do about it. */
import { PhBookOpenText, PhEyeSlash, PhLightbulb, PhMagicWand } from "@phosphor-icons/vue";
import { DropdownMenuItem, DropdownMenuLabel } from "@/components/ui/dropdown-menu";
import { useQueryHints } from "@/composables/useQueryHints";
import type { QueryHint } from "@/lib/queryHints";

defineProps<{ hint: QueryHint }>();
const { apply, hide } = useQueryHints();
const docs = (path: string) => window.open(`${import.meta.env.BASE_URL.replace(/\/$/, "")}${path}`, "_blank", "noopener");
</script>

<template>
  <DropdownMenuLabel class="flex gap-2 py-1.5" data-test-id="query-hint">
    <PhLightbulb weight="duotone" class="mt-0.5 size-4 shrink-0 text-amber-500 dark:text-amber-400" />
    <span class="min-w-0">
      <span class="block text-sm font-medium">{{ hint.title }}</span>
      <span class="mt-0.5 block text-xs font-normal leading-relaxed text-muted-foreground">{{ hint.text }}</span>
    </span>
  </DropdownMenuLabel>
  <DropdownMenuItem v-if="hint.fix" data-action="hint-fix" @select="apply(hint)">
    <PhMagicWand weight="duotone" class="size-4" />
    {{ hint.fix.label }}
  </DropdownMenuItem>
  <DropdownMenuItem @select="docs(hint.href)">
    <PhBookOpenText weight="duotone" class="size-4" />
    Read more in the handbook
  </DropdownMenuItem>
  <DropdownMenuItem @select="hide(hint)">
    <PhEyeSlash weight="duotone" class="size-4" />
    Hide this hint
  </DropdownMenuItem>
</template>
