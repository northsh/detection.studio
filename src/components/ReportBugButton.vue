<script lang="ts" setup>
import { PhMegaphone } from "@phosphor-icons/vue";
import { SidebarMenuButton, useSidebar } from "@/components/ui/sidebar";
import { reportBug } from "@/lib/reportBug";

const { setOpenMobile } = useSidebar();

function report() {
  // The phone's sidebar is a modal sheet, which would block the form
  setOpenMobile(false);
  reportBug();
}
</script>

<template>
  <SidebarMenuButton tooltip="Report a bug" @click="report">
    <PhMegaphone weight="duotone" />
    <span>Report a bug</span>
  </SidebarMenuButton>
</template>
