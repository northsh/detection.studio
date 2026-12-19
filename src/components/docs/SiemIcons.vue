<script setup lang="ts">
/** The SIEMs a problem mostly affects, as logos, with a note on hover: <SiemIcons ids="splunk,esql" note="..." /> */
import { computed } from "vue";
import SiemMark from "./SiemMark.vue";
import { supportedSiems } from "@/types/SIEMs";

const props = defineProps<{ ids: string; note?: string }>();
const list = computed(() =>
  props.ids
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean),
);
const names = computed(() =>
  list.value.map((id) => (id === "kusto" ? "Sentinel and Defender" : (supportedSiems.find((s) => s.id === id)?.name.replace("ES | QL", "Elastic") ?? id))),
);
const title = computed(() => props.note ?? `Mostly seen in ${names.value.join(", ")}`);
</script>

<template>
  <span class="relative inline-flex items-center gap-1.5 whitespace-nowrap align-middle" :title="title" tabindex="0">
    <SiemMark v-for="id in list" :key="id" :spec="id" />
    <span class="sr-only">{{ title }}</span>
  </span>
</template>
