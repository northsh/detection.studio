<script lang="ts" setup>
import { defineAsyncComponent } from "vue";
import { useRoute } from "vue-router";
import { useSettingsStore } from "@/stores/SettingsStore";
import { useAppColorMode } from "@/composables/useAppColorMode";

// The Studio shell (sidebar, workspace stores) loads only off the docs
const StudioShell = defineAsyncComponent(() => import("@/components/StudioShell.vue"));

const route = useRoute();

// Apply persisted theme on boot
const settingsStore = useSettingsStore();
const { colorMode } = useAppColorMode();
colorMode.value = settingsStore.theme === "system" ? "auto" : settingsStore.theme;
</script>

<template>
  <!-- The docs have their own full-width layout -->
  <router-view v-if="route.meta.docs" />
  <StudioShell v-else />
</template>
