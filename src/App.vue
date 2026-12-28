<script lang="ts" setup>
import { useHead } from "@unhead/vue";
import { defineAsyncComponent } from "vue";
import { useRoute } from "vue-router";
import { useAppColorMode } from "@/composables/useAppColorMode";

// The Studio shell (sidebar, workspace stores) loads only off the docs
const StudioShell = defineAsyncComponent(() => import("@/components/StudioShell.vue"));

const route = useRoute();

// Apply the theme saved in the settings store, and keep <html> in step with it
useAppColorMode();

// The build replaces index.html's viewport tag with unhead's own. Without
// maximum-scale an iPhone zooms in on every field with text under 16px, the
// editor included, and stays zoomed.
useHead({ meta: [{ name: "viewport", content: "width=device-width, initial-scale=1, maximum-scale=1, user-scalable=no" }] });
</script>

<template>
  <!-- The docs have their own full-width layout -->
  <router-view v-if="route.meta.docs" />
  <StudioShell v-else />
</template>
