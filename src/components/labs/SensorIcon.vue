<script setup lang="ts">
/** What a sensor logs, as a drawing */
import type { Component } from "vue";
import { PhBird, PhCode, PhCube, PhGraph, PhHexagon, PhPulse, PhScroll, PhShieldCheck, PhStack, PhTerminalWindow } from "@phosphor-icons/vue";
import type { Sensor } from "@/lib/labs";

defineProps<{ sensor: Sensor }>();
const ICONS: Record<Sensor, Component> = {
  "command-lines": PhTerminalWindow,
  "audit-policy": PhShieldCheck,
  powershell: PhCode,
  sysmon: PhPulse,
  "more-logs": PhStack,
  auditd: PhScroll,
  "kubernetes-audit": PhCube,
  falco: PhBird,
  hubble: PhGraph,
  tetragon: PhHexagon,
  "endpoint-security": PhShieldCheck,
};
</script>

<template><component :is="ICONS[sensor]" weight="duotone" class="size-4 shrink-0" aria-hidden="true" /></template>
