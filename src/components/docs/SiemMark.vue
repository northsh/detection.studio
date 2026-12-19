<script setup lang="ts">
/** The logo of a target spec's SIEM ("kusto@microsoft_xdr" → KQL), or a generic mark. */
import { computed } from "vue";
import { Database } from "lucide-vue-next";
import { parseTarget } from "@/lib/docsTarget";
import { supportedSiems } from "@/types/SIEMs";
import SqliteLogo from "@/images/sqlite.svg?component";

const props = defineProps<{ spec: string }>();
const siem = computed(() => supportedSiems.find((s) => s.id === parseTarget(props.spec).target));
const icon = computed(() => (parseTarget(props.spec).target === "sqlite" ? SqliteLogo : (siem.value?.icon ?? Database)));
</script>

<template>
  <component :is="icon" class="size-3.5 shrink-0" :class="siem?.colorClass" />
</template>
