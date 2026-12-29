<script lang="ts" setup>
/** The sidebar's way into the ⌘K palette, which is the only one on a touch screen */
import { onMounted, ref } from "vue";
import { Search } from "lucide-vue-next";
import { SidebarMenuButton, SidebarMenuItem, useSidebar } from "@/components/ui/sidebar";
import { isMac, palette, shortcutKeys } from "@/lib/commands";

const { setOpenMobile } = useSidebar();

// Only the browser knows the keyboard, so the keys are not in the prerendered page
const keys = ref<string[]>([]);
onMounted(() => (keys.value = shortcutKeys("mod+k", isMac())));

function open() {
  // The phone's sidebar is a modal sheet, which would cover the palette
  setOpenMobile(false);
  palette.value = "all";
}
</script>

<template>
  <SidebarMenuItem>
    <SidebarMenuButton
      tooltip="Search or run a command"
      class="font-medium text-muted-foreground group-data-[collapsible=icon]:p-1.5! hover:text-foreground"
      data-test-id="open-palette"
      @click="open"
    >
      <span class="inline-flex size-5 shrink-0 items-center justify-center"><Search class="size-3.5" /></span>
      <span>Search</span>
      <kbd v-if="keys.length" class="ml-auto font-sans text-xs font-normal text-muted-foreground max-md:hidden">{{ keys.join(" ") }}</kbd>
    </SidebarMenuButton>
  </SidebarMenuItem>
</template>
