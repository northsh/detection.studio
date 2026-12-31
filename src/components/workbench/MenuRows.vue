<script setup lang="ts">
/** The rows of a menu, for the menu bar and for right-click menus */
import { computed } from "vue";
import {
  ContextMenuItem,
  ContextMenuLabel,
  ContextMenuPortal,
  ContextMenuSeparator,
  ContextMenuSub,
  ContextMenuSubContent,
  ContextMenuSubTrigger,
  MenubarItem,
  MenubarLabel,
  MenubarPortal,
  MenubarSeparator,
  MenubarSub,
  MenubarSubContent,
  MenubarSubTrigger,
} from "reka-ui";
import { Check, ChevronRight } from "lucide-vue-next";
import { isMac, shortcutKeys, type Command, type MenuRow } from "@/lib/commands";
import { MENU, MENU_ITEM } from "@/lib/menuStyle";

defineOptions({ name: "MenuRows" });
const props = defineProps<{ rows: MenuRow[]; kind: "bar" | "context" }>();
const emit = defineEmits<{ pick: [command: Command] }>();

const parts = computed(() =>
  props.kind === "bar"
    ? {
        Item: MenubarItem,
        Label: MenubarLabel,
        Line: MenubarSeparator,
        Sub: MenubarSub,
        Trigger: MenubarSubTrigger,
        Portal: MenubarPortal,
        Content: MenubarSubContent,
      }
    : {
        Item: ContextMenuItem,
        Label: ContextMenuLabel,
        Line: ContextMenuSeparator,
        Sub: ContextMenuSub,
        Trigger: ContextMenuSubTrigger,
        Portal: ContextMenuPortal,
        Content: ContextMenuSubContent,
      },
);
const keys = (shortcut: string) => shortcutKeys(shortcut, isMac()).join(isMac() ? "" : "+");
</script>

<template>
  <template v-for="row in rows" :key="row.key">
    <component :is="parts.Line" v-if="'line' in row" class="mx-1 my-1 h-px bg-border" />
    <component :is="parts.Label" v-else-if="'heading' in row" class="px-2 pt-1.5 pb-1 text-[11px] text-muted-foreground">{{ row.heading }}</component>
    <component :is="parts.Sub" v-else-if="'rows' in row">
      <component :is="parts.Trigger" :class="MENU_ITEM">
        <span class="w-3.5" /><span class="flex-1">{{ row.label }}</span
        ><ChevronRight class="size-3 opacity-60" />
      </component>
      <component :is="parts.Portal">
        <component
          :is="parts.Content"
          :class="[
            MENU,
            'max-w-96 overflow-y-auto',
            kind === 'bar' ? 'max-h-(--reka-menubar-content-available-height)' : 'max-h-(--reka-context-menu-content-available-height)',
          ]"
          :side-offset="2"
        >
          <MenuRows :rows="row.rows" :kind="kind" @pick="(c) => emit('pick', c)" />
        </component>
      </component>
    </component>
    <component
      :is="parts.Item"
      v-else-if="'command' in row"
      :class="[MENU_ITEM, row.command.danger && 'text-red-700 dark:text-red-400']"
      :disabled="!!row.command.disabled?.()"
      :data-command="row.command.id"
      @select="emit('pick', row.command)"
    >
      <span class="flex w-3.5 shrink-0 justify-center">
        <Check v-if="row.command.checked?.()" class="size-3.5" />
        <component :is="row.command.icon" v-else-if="row.command.icon && row.command.logo" class="size-3.5 opacity-75" />
      </span>
      <span class="min-w-0 flex-1 truncate">{{ row.command.title }}</span>
      <span v-if="row.command.detail" class="max-w-40 truncate pl-4 opacity-60">{{ row.command.detail }}</span>
      <kbd v-if="row.command.shortcut" class="pl-6 font-sans opacity-60">{{ keys(row.command.shortcut) }}</kbd>
    </component>
  </template>
</template>
