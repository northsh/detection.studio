<script setup lang="ts">
/** One filter as a button with a list to tick, each value with the number of tests it would leave */
import { computed, ref, type Component } from "vue";
import { ChevronDown } from "lucide-vue-next";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Button } from "@/components/ui/button";

export interface FacetOption {
  value: string;
  label: string;
  /** Belongs to the option above it */
  inset?: boolean;
}
const props = defineProps<{ label: string; icon: Component; options: FacetOption[]; counts?: Record<string, number> }>();
const chosen = defineModel<string[]>({ required: true });

const find = ref("");
const shown = computed(() => props.options.filter((o) => o.label.toLowerCase().includes(find.value.trim().toLowerCase())));
const toggle = (v: string) => (chosen.value = chosen.value.includes(v) ? chosen.value.filter((x) => x !== v) : [...chosen.value, v]);
</script>

<template>
  <Popover @update:open="find = ''">
    <PopoverTrigger as-child>
      <Button
        variant="outline"
        class="h-9 min-w-0 gap-1 px-2 font-normal pointer-coarse:h-10 max-sm:justify-between max-sm:text-[13px] sm:gap-1.5 sm:px-2.5"
        :class="chosen.length > 0 && 'border-primary/50 bg-primary/5 font-medium dark:bg-primary/10'"
      >
        <component :is="icon" weight="duotone" class="hidden size-4 text-muted-foreground sm:block" aria-hidden="true" />
        {{ label }}
        <span v-if="chosen.length" class="min-w-4 text-center tabular-nums text-primary">{{ chosen.length }}</span>
        <ChevronDown class="size-3.5 text-muted-foreground" :class="chosen.length > 0 && 'max-sm:hidden'" aria-hidden="true" />
      </Button>
    </PopoverTrigger>
    <PopoverContent
      align="start"
      :collision-padding="12"
      class="flex max-h-(--reka-popover-content-available-height) w-72 flex-col overflow-hidden p-0 text-sm"
      :aria-label="label"
    >
      <input
        v-if="options.length > 8"
        v-model="find"
        type="text"
        class="h-9 shrink-0 border-b bg-transparent px-3 text-base outline-none placeholder:text-muted-foreground md:text-sm"
        :placeholder="`Find in ${label.toLowerCase()}`"
        :aria-label="`Find in ${label.toLowerCase()}`"
      />
      <div class="min-h-0 overflow-y-auto overscroll-contain p-1">
        <label
          v-for="o in shown"
          :key="o.value"
          class="flex h-8 cursor-pointer items-center gap-2 rounded-sm px-2 hover:bg-accent pointer-coarse:h-10"
          :class="[o.inset && 'pl-7', !counts?.[o.value] && !chosen.includes(o.value) && 'text-muted-foreground']"
        >
          <input type="checkbox" class="size-4 shrink-0 accent-primary" :checked="chosen.includes(o.value)" @change="toggle(o.value)" />
          <slot name="icon" :value="o.value" />
          <span class="truncate">{{ o.label }}</span>
          <span class="ml-auto pl-2 tabular-nums text-muted-foreground">{{ (counts?.[o.value] ?? 0).toLocaleString("en-GB") }}</span>
        </label>
        <p v-if="!shown.length" class="p-2 text-muted-foreground">Nothing by that name.</p>
      </div>
      <button v-if="chosen.length" type="button" class="h-9 shrink-0 border-t text-muted-foreground hover:text-foreground" @click="chosen = []">
        Clear {{ label.toLowerCase() }}
      </button>
    </PopoverContent>
  </Popover>
</template>
