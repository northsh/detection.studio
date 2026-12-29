<script setup lang="ts">
/** The logo of a system's maker, or a drawing for a domain */
import { computed, type Component } from "vue";
import { PhAppleLogo, PhLinuxLogo, PhTreeStructure, PhWindowsLogo } from "@phosphor-icons/vue";

const props = defineProps<{ platform: string; kind?: string }>();
const LOGOS: Record<string, Component> = { windows: PhWindowsLogo, linux: PhLinuxLogo, macos: PhAppleLogo };
const icon = computed(() => (props.kind === "domain" ? PhTreeStructure : (LOGOS[props.platform] ?? PhLinuxLogo)));
</script>

<template><component :is="icon" weight="duotone" class="size-4 shrink-0" aria-hidden="true" /></template>
