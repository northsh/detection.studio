<script lang="ts" setup>
import { defineAsyncComponent } from "vue";
import { useRoute } from "vue-router";
import { useAppColorMode } from "@/composables/useAppColorMode";

// The Studio shell (sidebar, workspace stores) loads only off the docs
const StudioShell = defineAsyncComponent(() => import("@/components/StudioShell.vue"));

const route = useRoute();

// Apply the theme saved in the settings store, and keep <html> in step with it
useAppColorMode();
</script>

<template>
  <!-- The docs have their own full-width layout -->
  <router-view v-if="route.meta.docs" />
  <StudioShell v-else />
</template>
