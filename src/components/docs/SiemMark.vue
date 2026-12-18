<script setup lang="ts">
/** The logo of a target spec's SIEM ("kusto@microsoft_xdr" → KQL), or a generic mark. */
import { computed } from "vue";
import { Database } from "lucide-vue-next";
import { parseTarget } from "@/lib/docsEngine";
import { supportedSiems } from "@/types/SIEMs";
import SqliteLogo from "@/images/sqlite.svg?component";

const props = defineProps<{ spec: string }>();
const icon = computed(() => {
  const target = parseTarget(props.spec).target;
  if (target === "sqlite") return SqliteLogo;
  return supportedSiems.find((s) => s.id === target)?.icon ?? Database;
});
</script>

<template>
  <component :is="icon" class="size-3.5 shrink-0" />
</template>
