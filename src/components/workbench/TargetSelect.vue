<script setup lang="ts">
/** Picks a target from a menu grouped by vendor. Without a value it adds one */
import { computed } from "vue";
import { PhPlus } from "@phosphor-icons/vue";
import { ChevronDown } from "lucide-vue-next";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import { supportedSiems } from "@/types/SIEMs";

const props = defineProps<{ modelValue?: string; taken: string[] }>();
const emit = defineEmits<{ "update:modelValue": [target: string] }>();

const selected = computed(() => supportedSiems.find((s) => s.id === props.modelValue));
const label = (s: (typeof supportedSiems)[number]) => (s.company && s.company !== s.name && !s.name.includes(s.company) ? `${s.company} ${s.name}` : s.name);
const siems = computed(() => [...supportedSiems].sort((a, b) => label(a).localeCompare(label(b))));
</script>

<template>
  <DropdownMenu>
    <DropdownMenuTrigger as-child>
      <button
        type="button"
        class="pane-button min-w-0 shrink"
        :class="selected && 'text-foreground!'"
        :aria-label="selected ? 'Change the target' : 'Add a target'"
      >
        <template v-if="selected">
          <component :is="selected.icon as any" class="shrink-0" :class="selected.colorClass" />
          <span class="truncate font-medium">{{ selected.name }}</span>
          <ChevronDown class="size-3! shrink-0 opacity-60" />
        </template>
        <template v-else><PhPlus />Add a target</template>
      </button>
    </DropdownMenuTrigger>
    <DropdownMenuContent align="start" class="max-h-80 w-60">
      <DropdownMenuItem v-for="s in siems" :key="s.id" :disabled="taken.includes(s.id)" class="gap-2 py-1 text-xs" @select="emit('update:modelValue', s.id)">
        <component :is="s.icon as any" class="size-3.5 shrink-0" :class="s.colorClass" />{{ label(s) }}
      </DropdownMenuItem>
    </DropdownMenuContent>
  </DropdownMenu>
</template>
