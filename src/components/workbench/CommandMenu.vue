<script setup lang="ts">
/** A right-click menu of commands around whatever is in the slot, which is one element */
import { ref } from "vue";
import { ContextMenuContent, ContextMenuPortal, ContextMenuRoot, ContextMenuTrigger } from "reka-ui";
import MenuRows from "@/components/workbench/MenuRows.vue";
import { useMenuPick } from "@/composables/useMenuPick";
import { menuRows, type MenuEntry, type MenuRow } from "@/lib/commands";
import { MENU } from "@/lib/menuStyle";

const props = defineProps<{
  /** Asked for each time the menu opens */
  entries: () => MenuEntry[];
  /** Text to edit: a long press selects a word there, as phones do everywhere */
  text?: boolean;
}>();
const rows = ref<MenuRow[]>([]);
const { pick, closed } = useMenuPick();

/** Shift and a right click give the browser's own menu */
function onContextMenu(e: MouseEvent) {
  const touch = props.text && matchMedia("(pointer: coarse)").matches;
  if (e.shiftKey || touch) e.stopPropagation();
}
</script>

<template>
  <ContextMenuRoot @update:open="(open) => open && (rows = menuRows(entries()))">
    <ContextMenuTrigger
      as-child
      @contextmenu.capture="onContextMenu"
      @pointerdown.capture="(e: PointerEvent) => text && e.pointerType !== 'mouse' && e.stopPropagation()"
    >
      <slot />
    </ContextMenuTrigger>
    <ContextMenuPortal>
      <ContextMenuContent
        :class="[MENU, 'max-h-(--reka-context-menu-content-available-height) max-w-96 overflow-y-auto']"
        data-test-id="command-menu"
        @close-auto-focus="closed"
      >
        <MenuRows :rows="rows" kind="context" @pick="pick" />
      </ContextMenuContent>
    </ContextMenuPortal>
  </ContextMenuRoot>
</template>
